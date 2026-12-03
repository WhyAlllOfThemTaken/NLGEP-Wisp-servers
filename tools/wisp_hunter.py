#!/usr/bin/env python3
"""
wisp_hunter.py - continuous Wisp server discovery pipeline.

Sources  ->  crawl queue  ->  extract (HTML + JS + decoded blobs)  ->  probe queue  ->  feature tests  ->  vault (SQLite)
   ^                                   |
   +---------- snowball: links, iframes, partner pages, decoded hostnames from proxy sites

Sources
  * GitHub repo search (homepages) and code search (needs GITHUB_TOKEN)
  * Web search: DuckDuckGo (no key) and Brave (BRAVE_API_KEY)
  * Certificate Transparency: crt.sh keyword polling, plus an optional live CertStream feed
  * Feeds: your own list of URLs (link lists, lazylists, raw GitHub files) re-fetched on a timer
  * Snowball: links, iframes and partner pages found on proxy sites

Extraction (what was learned from real sites)
  * plain wss:// URLs
  * config entries like  wisp:"/c30fd5cb2e2c74/"          (randomized paths)
  * location.host + "/wispr/" style paths                  (custom paths)
  * base64 strings, decoded both forwards AND reversed     (hidden server lists)
  * base64-encoded HTML inside SVG/HTML files              (lazylist wrappers -> iframe targets)

Feature tests per server (one connection, a few small streams)
  up, wisp version, buffer, latency, TCP works, UDP works, DNS clean, throttled, optional speed test

Usage
  pip install aiohttp
  python wisp_hunter.py                         # run forever, Ctrl+C to stop
  python wisp_hunter.py --feeds feeds.txt --certstream --bench-mb 1
  python wisp_hunter.py --export-only           # just rewrite alive.json / alive.txt from the vault
  GITHUB_TOKEN=ghp_xxx BRAVE_API_KEY=xxx python wisp_hunter.py
"""
import argparse
import asyncio
import base64
import json
import os
import re
import sqlite3
import struct
import time
from urllib.parse import urljoin, urlparse, unquote

import aiohttp

# =============================================================== Wisp protocol

T_CONNECT, T_DATA, T_CONTINUE, T_CLOSE, T_INFO = 0x01, 0x02, 0x03, 0x04, 0x05
ST_TCP, ST_UDP = 0x01, 0x02
CLOSE_REASONS = {
    0x01: "unknown", 0x02: "voluntary", 0x03: "network error", 0x41: "invalid info",
    0x42: "unreachable", 0x43: "timeout", 0x44: "refused", 0x47: "tcp timeout",
    0x48: "blocked", 0x49: "throttled", 0x81: "client error",
}


def pkt(ptype, sid, payload=b""):
    return struct.pack("<BI", ptype, sid) + payload


def connect_pkt(sid, stype, host, port):
    return pkt(T_CONNECT, sid, struct.pack("<BH", stype, port) + host.encode())


def parse_pkt(b):
    if len(b) < 5:
        return None, None, b""
    return b[0], struct.unpack("<I", b[1:5])[0], b[5:]


def http_get(host, path="/"):
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: wisp-hunter\r\n"
            f"Accept: */*\r\nConnection: close\r\n\r\n").encode()


DNS_QUERY = (struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
             + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1))
TCP_TEST_HOST = "example.com"
AD_TEST_HOST = "pagead2.googlesyndication.com"   # blocked by most filtering DNS
BENCH_HOST = "speedtest.tele2.net"               # plain-HTTP test files: /1MB.zip, /10MB.zip


class WispConn:
    def __init__(self, ws):
        self.ws, self.version, self.buffer, self.next_sid = ws, None, None, 1

    async def _recv(self, timeout):
        msg = await asyncio.wait_for(self.ws.receive(), timeout)
        if msg.type != aiohttp.WSMsgType.BINARY:
            raise ConnectionError("non-binary message")
        return parse_pkt(msg.data)

    async def handshake(self, timeout):
        t, sid, p = await self._recv(timeout)
        if sid != 0:
            raise ValueError("bad stream id")
        if t == T_CONTINUE:
            self.version = "1"
        elif t == T_INFO:                       # Wisp v2: answer with our own INFO, then expect CONTINUE
            self.version = f"{p[0]}.{p[1]}" if len(p) >= 2 else "2"
            await self.ws.send_bytes(pkt(T_INFO, 0, bytes([2, 0])))
            t, sid, p = await self._recv(timeout)
            if t != T_CONTINUE:
                raise ValueError("v2 without CONTINUE")
        else:
            raise ValueError("not wisp")
        self.buffer = struct.unpack("<I", p[:4])[0] if len(p) >= 4 else None

    async def exchange(self, stype, host, port, payload, want, timeout):
        """Open a stream, send payload, read until `want` bytes, CLOSE or timeout.
        Returns (data, close_reason, elapsed_seconds)."""
        sid = self.next_sid
        self.next_sid += 1
        await self.ws.send_bytes(connect_pkt(sid, stype, host, port))
        if payload:
            await self.ws.send_bytes(pkt(T_DATA, sid, payload))
        got, reason, t0 = bytearray(), None, time.monotonic()
        try:
            while len(got) < want:
                left = timeout - (time.monotonic() - t0)
                if left <= 0:
                    break
                t, s, p = await self._recv(left)
                if s != sid:
                    continue
                if t == T_DATA:
                    got += p
                elif t == T_CLOSE:
                    reason = CLOSE_REASONS.get(p[0], hex(p[0])) if p else "closed"
                    break
        except (asyncio.TimeoutError, ConnectionError):
            pass
        if reason is None:
            try:
                await self.ws.send_bytes(pkt(T_CLOSE, sid, b"\x02"))
            except Exception:
                pass
        return bytes(got), reason, time.monotonic() - t0


async def check_server(session, url, bench_mb=0, timeout=8):
    r = {"url": url, "up": 0}
    try:
        t0 = time.monotonic()
        async with session.ws_connect(url, timeout=timeout, heartbeat=None, max_msg_size=0) as ws:
            c = WispConn(ws)
            await c.handshake(timeout)
            r.update(up=1, version=c.version, buffer=c.buffer, latency_ms=int((time.monotonic() - t0) * 1000))
            reasons = []

            data, why, _ = await c.exchange(ST_TCP, TCP_TEST_HOST, 80, http_get(TCP_TEST_HOST), 12, timeout)
            r["tcp"] = int(data.startswith(b"HTTP/1."))
            reasons.append(why)

            data, why, _ = await c.exchange(ST_TCP, AD_TEST_HOST, 80, http_get(AD_TEST_HOST), 12, timeout)
            r["dns_clean"] = int(data.startswith(b"HTTP/1."))
            reasons.append(why)

            data, why, _ = await c.exchange(ST_UDP, "1.1.1.1", 53, DNS_QUERY, 12, timeout)
            r["udp"] = int(len(data) >= 12 and data[:2] == b"\x12\x34")
            reasons.append(why)

            if bench_mb and r["tcp"]:
                path = "/10MB.zip" if bench_mb >= 10 else "/1MB.zip"
                size = 10_000_000 if bench_mb >= 10 else 1_000_000
                data, why, el = await c.exchange(ST_TCP, BENCH_HOST, 80, http_get(BENCH_HOST, path), size, 30)
                if len(data) > size // 4 and el > 0:
                    r["speed_mbs"] = round(len(data) / el / 1e6, 2)
                reasons.append(why)

            r["throttled"] = int("throttled" in reasons)
    except Exception as e:
        r["error"] = type(e).__name__
    return r


# =============================================================== extraction

WSS_RE = re.compile(r"""wss?://[A-Za-z0-9.\-:]+(?:/[^\s"'`<>\\)]*)?""")
WISP_CFG_RE = re.compile(r"""wisp["']?\s*[:=]\s*["'`](/[^"'`\s]{1,80})["'`]""", re.I)
HOST_PATH_RE = re.compile(r"""location\s*(?:\.host|\[\s*["']host["']\s*\])\s*\+[^;]{0,300}?["'`](/[A-Za-z0-9_\-./]{1,60}/)["'`]""")
QUOTED_PATH_RE = re.compile(r"""["'`](/[A-Za-z0-9_\-]{2,40}/)["'`]""")
B64_RE = re.compile(r"""["'`]([A-Za-z0-9+/]{12,}={0,2})["'`]""")
DOMAIN_RE = re.compile(r"""^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$""")
LINK_RE = re.compile(r"""<(?:a|iframe)[^>]+(?:href|src)\s*=\s*["'](https?://[^"'#\s]+)""", re.I)
SCRIPT_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
PRELOAD_RE = re.compile(r"""<link[^>]+href\s*=\s*["']([^"']+\.m?js[^"']*)["']""", re.I)
IMPORT_RE = re.compile(r"""(?:import\(|from\s+|importScripts\()\s*["'`](\.{0,2}/[^"'`]+\.m?js[^"'`]*)["'`]""")

PROXY_FINGERPRINTS = re.compile(
    r"scramjet|uv\.bundle|uv\.config|__uv\$|ultraviolet|epoxy|libcurl|bare-?mux|baremux|"
    r"wisp|rammerhead|setTransport|EpoxyTransport|LibcurlTransport", re.I)

SKIP_HOSTS = (
    "github.com", "githubusercontent.com", "gitlab.com", "npmjs.com", "discord.gg", "discord.com",
    "youtube.com", "twitter.com", "x.com", "google.com", "googleapis.com", "gstatic.com",
    "googletagmanager.com", "googlesyndication.com", "doubleclick.net", "reddit.com",
    "cloudflare.com", "cloudflareinsights.com", "jsdelivr.net", "unpkg.com", "cdnjs.com",
    "wikipedia.org", "w3.org", "facebook.com", "instagram.com", "tiktok.com", "apple.com",
    "microsoft.com", "bing.com", "duckduckgo.com", "yahoo.com", "brave.com", "mozilla.org",
)


def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def skip_host(host):
    return (not host or host in ("localhost", "127.0.0.1")
            or any(host == h or host.endswith("." + h) for h in SKIP_HOSTS))


def decode_b64_strings(text, limit=400):
    """Decode base64 string literals forwards and reversed (hidden server lists, encoded pages)."""
    out = []
    for i, m in enumerate(B64_RE.finditer(text)):
        if i >= limit:
            break
        s = m.group(1)
        try:
            raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
            dec = raw.decode("utf-8")
        except Exception:
            continue
        if not dec.isprintable() and "<" not in dec:
            continue
        out.append(dec)
        out.append(dec[::-1])
    return out


def extract(text, base_url):
    """Return dict of candidate wss URLs, wisp paths, hostnames and links found in text."""
    res = {"wss": set(), "paths": set(), "hosts": set(), "links": set(), "hidden_links": set(), "proxy": False}
    texts = [text] + decode_b64_strings(text)
    for t in texts:
        res["wss"].update(WSS_RE.findall(t))
        res["paths"].update(WISP_CFG_RE.findall(t))
        res["paths"].update(HOST_PATH_RE.findall(t))
        # links hidden inside encoded blobs (SVG/HTML wrappers) are always worth following
        res["links" if t is text else "hidden_links"].update(LINK_RE.findall(t))
        if PROXY_FINGERPRINTS.search(t):
            res["proxy"] = True
        # quoted /paths/ near websocket code
        for m in re.finditer(r"wss?:|WebSocket|wisp", t):
            window = t[max(0, m.start() - 300): m.end() + 300]
            res["paths"].update(QUOTED_PATH_RE.findall(window))
        # a decoded string that is itself a bare domain (reversed-base64 server lists)
        s = t.strip().lower()
        if t is not text and DOMAIN_RE.match(s):
            res["hosts"].add(s)
    res["paths"] = {p if p.endswith("/") else p + "/" for p in res["paths"]
                    if not re.search(r"\.(?:js|mjs|css|png|svg|html|json|wasm)/?$", p)}
    res["links"] = {urljoin(base_url, l) for l in res["links"]}
    res["hidden_links"] = {urljoin(base_url, l) for l in res["hidden_links"]}
    return res


# =============================================================== vault

SCHEMA = """
CREATE TABLE IF NOT EXISTS sites (
  host TEXT PRIMARY KEY, source TEXT, first_seen REAL, last_crawled REAL, is_proxy INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS servers (
  url TEXT PRIMARY KEY, source TEXT, first_seen REAL, last_checked REAL, up INTEGER, version TEXT,
  buffer INTEGER, latency_ms INTEGER, tcp INTEGER, udp INTEGER, dns_clean INTEGER, throttled INTEGER,
  speed_mbs REAL, error TEXT, fails INTEGER DEFAULT 0);
"""


class Vault:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)
        self.db.commit()

    def site_seen(self, host):
        return self.db.execute("SELECT 1 FROM sites WHERE host=?", (host,)).fetchone() is not None

    def add_site(self, host, source):
        self.db.execute("INSERT OR IGNORE INTO sites(host, source, first_seen) VALUES(?,?,?)",
                        (host, source, time.time()))

    def mark_crawled(self, host, is_proxy):
        self.db.execute("UPDATE sites SET last_crawled=?, is_proxy=MAX(is_proxy,?) WHERE host=?",
                        (time.time(), int(is_proxy), host))

    def server_seen(self, url):
        return self.db.execute("SELECT 1 FROM servers WHERE url=?", (url,)).fetchone() is not None

    def save_server(self, r, source):
        now = time.time()
        self.db.execute("INSERT OR IGNORE INTO servers(url, source, first_seen) VALUES(?,?,?)",
                        (r["url"], source, now))
        self.db.execute(
            """UPDATE servers SET last_checked=?, up=?, version=?, buffer=?, latency_ms=?, tcp=?, udp=?,
               dns_clean=?, throttled=?, speed_mbs=COALESCE(?, speed_mbs), error=?,
               fails=CASE WHEN ?=1 THEN 0 ELSE fails+1 END WHERE url=?""",
            (now, r.get("up", 0), r.get("version"), r.get("buffer"), r.get("latency_ms"), r.get("tcp"),
             r.get("udp"), r.get("dns_clean"), r.get("throttled"), r.get("speed_mbs"), r.get("error"),
             r.get("up", 0), r["url"]))

    def due_for_recheck(self, older_than, max_fails=6, limit=500):
        return [u for (u,) in self.db.execute(
            "SELECT url FROM servers WHERE (last_checked IS NULL OR last_checked < ?) AND fails < ? "
            "ORDER BY last_checked LIMIT ?", (time.time() - older_than, max_fails, limit))]

    def stats(self):
        q = lambda s: self.db.execute(s).fetchone()[0]
        return {
            "sites": q("SELECT COUNT(*) FROM sites"),
            "proxy_sites": q("SELECT COUNT(*) FROM sites WHERE is_proxy=1"),
            "servers": q("SELECT COUNT(*) FROM servers"),
            "up": q("SELECT COUNT(*) FROM servers WHERE up=1"),
            "udp": q("SELECT COUNT(*) FROM servers WHERE up=1 AND udp=1"),
            "dns_clean": q("SELECT COUNT(*) FROM servers WHERE up=1 AND dns_clean=1"),
            "no_throttle": q("SELECT COUNT(*) FROM servers WHERE up=1 AND throttled=0"),
            "v2": q("SELECT COUNT(*) FROM servers WHERE up=1 AND version NOT IN ('1')"),
            "top_speed": q("SELECT COALESCE(MAX(speed_mbs),0) FROM servers WHERE up=1"),
        }

    def export(self, json_path, txt_path):
        cols = ["url", "version", "buffer", "latency_ms", "tcp", "udp", "dns_clean", "throttled",
                "speed_mbs", "source", "last_checked"]
        rows = [dict(zip(cols, r)) for r in self.db.execute(
            f"SELECT {','.join(cols)} FROM servers WHERE up=1 "
            "ORDER BY COALESCE(speed_mbs,0) DESC, latency_ms ASC")]
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=1)
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("".join(r["url"] + "\n" for r in rows))
        return len(rows)

    def commit(self):
        self.db.commit()


# =============================================================== the pipeline

class Hunter:
    def __init__(self, args):
        self.a = args
        self.vault = Vault(args.db)
        self.crawl_q = asyncio.Queue(maxsize=50_000)
        self.probe_q = asyncio.Queue(maxsize=50_000)
        self.queued_sites, self.queued_probes = set(), set()
        self.host_sems = {}
        self.counters = {"pages": 0, "scripts": 0, "probes": 0, "found_up": 0, "ct_certs": 0}
        self.started = time.time()
        self.gh_token = os.environ.get("GITHUB_TOKEN")
        self.brave_key = os.environ.get("BRAVE_API_KEY")

    # ---------- queue helpers
    @staticmethod
    def site_key(url):
        """Shared hosts (path-style S3 buckets) are keyed by host + first path segment."""
        h = host_of(url)
        if re.match(r"^s3[.\-]([a-z0-9\-]+\.)*amazonaws\.com$", h):
            seg = urlparse(url).path.strip("/").split("/")[0]
            return (f"{h}/{seg}" if seg else None), url
        return h, f"https://{h}/"

    def queue_site(self, url, depth, source, force=False):
        h = host_of(url)
        if skip_host(h):
            return
        key, target = self.site_key(url)
        if not key:
            return
        if key in self.queued_sites or (not force and self.vault.site_seen(key)):
            return
        self.queued_sites.add(key)
        self.vault.add_site(key, source)
        try:
            self.crawl_q.put_nowait((target, depth, source))
        except asyncio.QueueFull:
            pass

    def queue_probe(self, url, source, force=False):
        url = url.rstrip(".,;")
        h = host_of(url)
        if not h or skip_host(h):
            return
        if not url.endswith("/"):
            url += "/"
        if url in self.queued_probes or (not force and self.vault.server_seen(url)):
            return
        self.queued_probes.add(url)
        try:
            self.probe_q.put_nowait((url, source))
        except asyncio.QueueFull:
            pass

    def sem_for(self, host):
        if host not in self.host_sems:
            self.host_sems[host] = asyncio.Semaphore(2)   # be polite: max 2 requests per host at once
        return self.host_sems[host]

    async def fetch(self, session, url, limit=3_000_000):
        h = host_of(url)
        async with self.sem_for(h):
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as r:
                    if r.status >= 400 and r.status != 404:      # some sites serve a decoy 404 with the real app
                        return ""
                    ctype = r.headers.get("Content-Type", "")
                    if ctype and not any(x in ctype for x in ("text", "javascript", "json", "svg", "xml")):
                        return ""
                    body = await r.content.read(limit)
                    return body.decode("utf-8", errors="ignore")
            except Exception:
                return ""

    # ---------- crawl worker (HTML + JS + decoded blobs)
    async def crawl_worker(self, session):
        while True:
            url, depth, source = await self.crawl_q.get()
            try:
                await self.crawl_one(session, url, depth, source)
            finally:
                self.crawl_q.task_done()

    async def crawl_one(self, session, url, depth, source):
        host = host_of(url)
        key = self.site_key(url)[0] or host
        static_host = "amazonaws.com" in host           # S3 can't run a Wisp server; don't probe it
        html = await self.fetch(session, url)
        self.counters["pages"] += 1
        if not html:
            self.vault.mark_crawled(key, False)
            return
        found = extract(html, url)
        scripts = {urljoin(url, s) for s in SCRIPT_RE.findall(html) + PRELOAD_RE.findall(html)}
        scripts = [s for s in scripts if host_of(s) == host][: self.a.max_scripts]
        seen_js = set()
        while scripts:
            s = scripts.pop()
            if s in seen_js:
                continue
            seen_js.add(s)
            js = await self.fetch(session, s)
            self.counters["scripts"] += 1
            if not js:
                continue
            f2 = extract(js, s)
            for k in ("wss", "paths", "hosts", "links", "hidden_links"):
                found[k] |= f2[k]
            found["proxy"] |= f2["proxy"]
            if len(seen_js) < self.a.max_scripts:       # follow module imports one level
                scripts += [urljoin(s, i) for i in IMPORT_RE.findall(js) if host_of(urljoin(s, i)) == host]

        self.vault.mark_crawled(key, found["proxy"])

        for w in found["wss"]:
            if "${" not in w and "…" not in w and host_of(w) not in ("host", ""):
                self.queue_probe(w, f"js:{key}")
        if found["proxy"] and not static_host:
            paths = list(found["paths"])[:8] or ["/wisp/"]
            if "/wisp/" not in paths:
                paths.append("/wisp/")
            for p in paths:
                self.queue_probe(f"wss://{host}{p}", f"path:{host}")
        for h in found["hosts"]:                      # decoded server hostnames
            self.queue_probe(f"wss://{h}/wisp/", f"decoded:{host}")
            self.queue_site(f"https://{h}/", depth + 1, f"decoded:{host}")
        if found["proxy"] and depth < self.a.depth:   # snowball only from real proxy sites
            for l in list(found["links"])[:60]:
                self.queue_site(l, depth + 1, f"snowball:{host}")
        if depth < self.a.depth:                      # encoded wrappers (lazylists) -> their targets
            for l in list(found["hidden_links"])[:100]:
                self.queue_site(l, depth + 1, f"hidden:{host}")

    # ---------- probe worker
    async def probe_worker(self, session):
        while True:
            url, source = await self.probe_q.get()
            try:
                r = await check_server(session, url, self.a.bench_mb)
                self.counters["probes"] += 1
                if r["up"] or self.vault.server_seen(url):
                    self.vault.save_server(r, source)
                if r["up"]:
                    self.counters["found_up"] += 1
                    feats = ",".join(k for k in ("tcp", "udp", "dns_clean") if r.get(k))
                    print(f"[+] {url}  v{r.get('version')} buf={r.get('buffer')} "
                          f"{r.get('latency_ms')}ms [{feats}]"
                          + (f" {r['speed_mbs']}MB/s" if r.get("speed_mbs") else "") + f"  <- {source}")
            finally:
                self.probe_q.task_done()

    # ---------- sources
    async def gh(self, session, path, params, accept="application/vnd.github+json"):
        headers = {"Accept": accept}
        if self.gh_token:
            headers["Authorization"] = f"Bearer {self.gh_token}"
        for _ in range(3):
            try:
                async with session.get("https://api.github.com" + path, params=params, headers=headers) as r:
                    if r.status == 200:
                        return await r.json()
                    if r.status in (403, 429):
                        reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 60))
                        await asyncio.sleep(max(5, min(120, reset - time.time())))
                        continue
                    return None
            except Exception:
                await asyncio.sleep(5)
        return None

    async def source_github(self, session):
        repo_q = ["wisp proxy", "scramjet", "ultraviolet proxy", "interstellar proxy", "epoxy transport",
                  "bare-mux", "libcurl-transport", "web proxy unblocker", "unblocked games proxy",
                  "rammerhead", "nebula proxy", "holy unblocker", "anura os", "wisp-server"]
        code_q = ['"wss://" "/wisp/"', 'wisp "wss://" path:config', '"/wisp/" scramjet', '"wisp:" "wss://"']
        while True:
            for q in repo_q:
                for page in (1, 2, 3):
                    d = await self.gh(session, "/search/repositories",
                                      {"q": q, "per_page": 100, "page": page, "sort": "updated"})
                    items = (d or {}).get("items", [])
                    for repo in items:
                        hp = (repo.get("homepage") or "").strip()
                        if hp:
                            self.queue_site(hp if hp.startswith("http") else "https://" + hp, 0, "github:repo")
                    await asyncio.sleep(2.2 if self.gh_token else 6.5)
                    if len(items) < 100:
                        break
            if self.gh_token:
                for q in code_q:
                    for page in range(1, 6):
                        d = await self.gh(session, "/search/code", {"q": q, "per_page": 100, "page": page},
                                          accept="application/vnd.github.text-match+json")
                        items = (d or {}).get("items", [])
                        for it in items:
                            for m in it.get("text_matches", []):
                                frag = m.get("fragment", "")
                                for w in WSS_RE.findall(frag):
                                    self.queue_probe(w, "github:code")
                        await asyncio.sleep(7)                 # code search: 10 requests/min
                        if len(items) < 100:
                            break
            await asyncio.sleep(self.a.github_every * 60)

    async def source_search(self, session):
        queries = ["ultraviolet proxy", "scramjet proxy", "interstellar proxy", "wisp proxy server",
                   "unblocked proxy site", "web proxy unblocker", "rammerhead proxy", "unblocked games proxy",
                   "proxy site for school", "nebula proxy", "holy unblocker", "best lazylist proxy links"]
        while True:
            for q in queries:
                if self.brave_key:
                    for off in range(3):
                        try:
                            async with session.get("https://api.search.brave.com/res/v1/web/search",
                                                   params={"q": q, "count": 20, "offset": off},
                                                   headers={"X-Subscription-Token": self.brave_key,
                                                            "Accept": "application/json"}) as r:
                                data = await r.json() if r.status == 200 else {}
                        except Exception:
                            data = {}
                        for x in data.get("web", {}).get("results", []):
                            self.queue_site(x.get("url", ""), 0, "search:brave")
                        await asyncio.sleep(1.2)
                for off in (0, 30):
                    try:
                        async with session.post("https://html.duckduckgo.com/html/", data={"q": q, "s": str(off)},
                                                timeout=aiohttp.ClientTimeout(total=15)) as r:
                            html = await r.text(errors="ignore")
                    except Exception:
                        html = ""
                    for m in re.findall(r"""uddg=([^&"']+)""", html):
                        self.queue_site(unquote(m), 0, "search:ddg")
                    await asyncio.sleep(4)
            await asyncio.sleep(self.a.search_every * 60)

    def ct_keywords(self):
        kws = ["unblock", "proxy", "wisp", "scramjet", "ultraviolet", "interstellar", "rammerhead", "lazylist"]
        if self.a.ct_broad:   # proxy sites often hide behind study-sounding names; much noisier
            kws += ["study", "math", "learn", "edu", "class", "tutor", "homework", "school"]
        return kws

    async def source_crtsh(self, session):
        while True:
            for kw in self.ct_keywords():
                try:
                    async with session.get("https://crt.sh/", params={"q": f"%{kw}%", "output": "json",
                                                                       "exclude": "expired"},
                                           timeout=aiohttp.ClientTimeout(total=90)) as r:
                        rows = await r.json(content_type=None) if r.status == 200 else []
                except Exception:
                    rows = []
                rows.sort(key=lambda x: x.get("entry_timestamp", ""), reverse=True)
                for row in rows[: self.a.crt_per_keyword]:
                    for name in row.get("name_value", "").split("\n"):
                        name = name.strip().lstrip("*.").lower()
                        if DOMAIN_RE.match(name):
                            self.queue_site(f"https://{name}/", 0, f"ct:{kw}")
                await asyncio.sleep(3)
            await asyncio.sleep(self.a.crt_every * 60)

    async def source_certstream(self, session):
        """Live CT firehose. Only domains whose names match keywords are crawled; only crawled pages
        that look like proxies get probed."""
        kws = self.ct_keywords()
        while True:
            try:
                async with session.ws_connect(self.a.certstream_url, heartbeat=30, max_msg_size=0) as ws:
                    print(f"[ct] connected to {self.a.certstream_url}")
                    async for msg in ws:
                        if msg.type != aiohttp.WSMsgType.TEXT:
                            continue
                        self.counters["ct_certs"] += 1
                        try:
                            data = json.loads(msg.data)
                            domains = data["data"]["leaf_cert"]["all_domains"]
                        except Exception:
                            continue
                        for d in domains:
                            d = d.lstrip("*.").lower()
                            if any(k in d for k in kws):
                                self.queue_site(f"https://{d}/", 0, "ct:stream")
            except Exception as e:
                print(f"[ct] stream error {type(e).__name__}, reconnecting in 30s")
            await asyncio.sleep(30)

    async def source_feeds(self, session):
        if not self.a.feeds:
            return
        while True:
            with open(self.a.feeds, encoding="utf-8") as f:
                feeds = [l.strip() for l in f if l.strip() and not l.startswith("#")]
            for feed in feeds:
                text = await self.fetch(session, feed, limit=10_000_000)
                found = extract(text, feed)
                for w in found["wss"]:
                    self.queue_probe(w, f"feed:{host_of(feed)}")
                for l in found["links"] | found["hidden_links"] | set(re.findall(r"https?://[^\s\"'<>)]+", text)):
                    self.queue_site(l, 0, f"feed:{host_of(feed)}", force=False)
                for h in found["hosts"]:
                    self.queue_site(f"https://{h}/", 0, f"feed:{host_of(feed)}")
            await asyncio.sleep(self.a.feeds_every * 60)

    async def source_seeds(self):
        for path in self.a.seeds or []:
            with open(path, encoding="utf-8") as f:
                for l in f:
                    l = l.strip().rstrip(",").strip().strip("\"'")   # also accepts wss.txt's  "wss://...",  format
                    if not l or l.startswith(("#", "//")):
                        continue
                    if l.startswith(("ws://", "wss://")):
                        self.queue_probe(l, "seed", force=True)
                    else:
                        self.queue_site(l if l.startswith("http") else "https://" + l, 0, "seed", force=True)

    async def recheck_loop(self):
        while True:
            for url in self.vault.due_for_recheck(self.a.recheck_every * 60):
                self.queue_probe(url, "recheck", force=True)
            self.queued_probes.clear()      # allow re-probing on the next cycle
            await asyncio.sleep(60)

    async def recrawl_loop(self):
        """Re-crawl known proxy sites periodically; their configs and server lists change."""
        while True:
            await asyncio.sleep(self.a.recrawl_every * 60)
            hosts = [h for (h,) in self.vault.db.execute(
                "SELECT host FROM sites WHERE is_proxy=1 AND last_crawled < ?",
                (time.time() - self.a.recrawl_every * 60,))]
            self.queued_sites.difference_update(hosts)
            for h in hosts:
                self.queue_site(f"https://{h}/" + ("index.html" if "amazonaws.com/" in h else ""), 0, "recrawl", force=True)

    async def stats_loop(self):
        while True:
            await asyncio.sleep(self.a.stats_every)
            self.vault.commit()
            s = self.vault.stats()
            n = self.vault.export(self.a.out_json, self.a.out_txt)
            up_h = (time.time() - self.started) / 3600
            c = self.counters
            print(f"\n=== vault: {s['servers']} servers ({s['up']} up, {s['udp']} UDP, {s['dns_clean']} DNS-clean, "
                  f"{s['no_throttle']} no-throttle, v2: {s['v2']}, top {s['top_speed']} MB/s) | "
                  f"sites {s['sites']} ({s['proxy_sites']} proxy)")
            print(f"    queues: crawl {self.crawl_q.qsize()} probe {self.probe_q.qsize()} | "
                  f"{c['pages'] / up_h:.0f} pages/h, {c['scripts'] / up_h:.0f} js/h, {c['probes'] / up_h:.0f} probes/h"
                  + (f", {c['ct_certs']} CT certs" if self.a.certstream else "")
                  + f" | exported {n} -> {self.a.out_txt}\n")

    async def run(self):
        conn = aiohttp.TCPConnector(limit=self.a.crawlers + self.a.probers + 20, ttl_dns_cache=300)
        headers = {"User-Agent": "Mozilla/5.0 (wisp-hunter; +https://github.com/)"}
        async with aiohttp.ClientSession(connector=conn, headers=headers) as session:
            await self.source_seeds()
            tasks = [asyncio.create_task(self.crawl_worker(session)) for _ in range(self.a.crawlers)]
            tasks += [asyncio.create_task(self.probe_worker(session)) for _ in range(self.a.probers)]
            tasks += [asyncio.create_task(self.recheck_loop()), asyncio.create_task(self.recrawl_loop()),
                      asyncio.create_task(self.stats_loop())]
            if not self.a.no_github:
                tasks.append(asyncio.create_task(self.source_github(session)))
            if not self.a.no_search:
                tasks.append(asyncio.create_task(self.source_search(session)))
            if not self.a.no_crt:
                tasks.append(asyncio.create_task(self.source_crtsh(session)))
            if self.a.certstream:
                tasks.append(asyncio.create_task(self.source_certstream(session)))
            if self.a.feeds:
                tasks.append(asyncio.create_task(self.source_feeds(session)))
            print(f"[*] hunter running: {self.a.crawlers} crawlers, {self.a.probers} probers. Ctrl+C to stop.")
            try:
                await asyncio.gather(*tasks)
            finally:
                self.vault.commit()


def main():
    ap = argparse.ArgumentParser(description="Continuous Wisp server discovery pipeline")
    ap.add_argument("--db", default="wisp_vault.db")
    ap.add_argument("--out-json", default="alive.json")
    ap.add_argument("--out-txt", default="alive.txt")
    ap.add_argument("--seeds", nargs="+", help="one or more files of sites or wss:// URLs to start from (wss.txt works too)")
    ap.add_argument("--feeds", help="file of feed URLs (link lists, lazylists, raw files) re-fetched on a timer")
    ap.add_argument("--crawlers", type=int, default=40)
    ap.add_argument("--probers", type=int, default=60)
    ap.add_argument("--depth", type=int, default=2, help="snowball hops from proxy sites")
    ap.add_argument("--max-scripts", type=int, default=40, help="JS files fetched per site")
    ap.add_argument("--bench-mb", type=int, default=0, help="speed test size (0=off, 1 or 10). Uses the server's bandwidth.")
    ap.add_argument("--certstream", action="store_true", help="also read a live CertStream feed")
    ap.add_argument("--certstream-url", default="wss://certstream.calidog.io/")
    ap.add_argument("--ct-broad", action="store_true", help="add study/math/edu-style CT keywords (noisy)")
    ap.add_argument("--crt-per-keyword", type=int, default=200)
    ap.add_argument("--no-github", action="store_true")
    ap.add_argument("--no-search", action="store_true")
    ap.add_argument("--no-crt", action="store_true")
    ap.add_argument("--github-every", type=int, default=180, help="minutes between GitHub sweeps")
    ap.add_argument("--search-every", type=int, default=240, help="minutes between search sweeps")
    ap.add_argument("--crt-every", type=int, default=60, help="minutes between crt.sh sweeps")
    ap.add_argument("--feeds-every", type=int, default=30)
    ap.add_argument("--recheck-every", type=int, default=30, help="minutes between server re-tests")
    ap.add_argument("--recrawl-every", type=int, default=360, help="minutes between proxy-site re-crawls")
    ap.add_argument("--stats-every", type=int, default=60, help="seconds between stats/export")
    ap.add_argument("--export-only", action="store_true")
    a = ap.parse_args()

    if a.export_only:
        v = Vault(a.db)
        print(json.dumps(v.stats(), indent=1))
        print(f"exported {v.export(a.out_json, a.out_txt)} servers")
        return
    try:
        asyncio.run(Hunter(a).run())
    except KeyboardInterrupt:
        print("\nstopped; vault saved.")


if __name__ == "__main__":
    main()
