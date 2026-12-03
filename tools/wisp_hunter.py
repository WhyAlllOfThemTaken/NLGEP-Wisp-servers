#!/usr/bin/env python3
"""
wisp_hunter.py v2 - continuous Wisp server discovery pipeline.

Sources  ->  crawl queue  ->  extract (HTML + JS + decoded blobs)  ->  probe queue  ->  feature tests  ->  vault (SQLite)
   ^                                   |
   +---- snowball: links, iframes, partner pages, server homepages, sibling subdomains, decoded hostnames

Sources (each wakes up early whenever the pipeline runs dry, so it never sits idle)
  * GitHub: repo search (rotating sort orders + recently created), topics, forks of popular proxy
    projects (deployed copies), GitHub Pages sites, code search for wss:// URLs (needs GITHUB_TOKEN)
  * urlscan.io: pages that connected to known Wisp servers, and pages with /wisp/ WebSockets
  * Web search: DuckDuckGo (no key) and Brave (BRAVE_API_KEY)
  * Certificate Transparency: crt.sh keyword sweeps, sibling-subdomain lookups for confirmed proxy
    domains, optional live CertStream feed
  * Feeds: your own list of URLs re-fetched on a timer

Extraction: plain wss:// URLs, wisp:"/random/" configs, location.host + "/path/", base64 decoded
forwards and reversed, base64 HTML inside SVG/HTML wrappers. On confirmed proxy sites it also tries
the paths that real servers use (/wisp/, /wispr/, /wi/, /socket/, /api/ ... plus paths it learns).

Tests per server: Wisp version (full v2 handshake: UDP extension, password/key auth, MOTD), buffer,
latency, TCP, UDP, DNS-clean, throttled, optional speed test.

Usage
  pip install aiohttp
  python wisp_hunter.py --seeds seeds.txt ../wispserverlist.txt --feeds feeds.txt
  GITHUB_TOKEN=ghp_xxx URLSCAN_API_KEY=xxx BRAVE_API_KEY=xxx python wisp_hunter.py ...
  python wisp_hunter.py --export-only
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
        self.ext = {}
        if t == T_CONTINUE:
            self.version = "1"
        elif t == T_INFO:
            # Wisp v2: INFO = major, minor, then [ext id u8][len u32 LE][data] entries
            self.version = f"{p[0]}.{p[1]}" if len(p) >= 2 else "2"
            i = 2
            while i + 5 <= len(p):
                eid, ln = p[i], struct.unpack("<I", p[i + 1:i + 5])[0]
                self.ext[eid] = p[i + 5:i + 5 + ln]
                i += 5 + ln
            reply = bytes([2, 0])
            if 0x01 in self.ext:                  # ask for UDP if the server offers it
                reply += bytes([0x01]) + struct.pack("<I", 0)
            await self.ws.send_bytes(pkt(T_INFO, 0, reply))
            t, sid, p = await self._recv(timeout)
            if t == T_CLOSE:
                raise PermissionError("auth required" if p and p[0] in (0xc0, 0xc1, 0xc2) else "rejected")
            if t != T_CONTINUE:
                raise ValueError("v2 without CONTINUE")
        else:
            raise ValueError("not wisp")
        self.buffer = struct.unpack("<I", p[:4])[0] if len(p) >= 4 else None

    @property
    def motd(self):
        m = getattr(self, "ext", {}).get(0x04)
        return m.decode("utf-8", "replace")[:300] if m else None

    @property
    def auth_required(self):
        ext = getattr(self, "ext", {})
        return int(any(ext.get(e, b"")[:1] == b"\x01" for e in (0x02, 0x03)))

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


    async def https_get(self, host, path="/", timeout=15, max_bytes=300_000):
        """Fetch https://host/path through this Wisp connection with real TLS (certificate checked).
        Returns (status_code or None, body_bytes, error or None, elapsed_seconds)."""
        import ssl
        sid = self.next_sid
        self.next_sid += 1
        t0 = time.monotonic()
        ctx = ssl.create_default_context()
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(inc, out, server_hostname=host)
        await self.ws.send_bytes(connect_pkt(sid, ST_TCP, host, 443))

        async def flush():
            data = out.read()
            if data:
                await self.ws.send_bytes(pkt(T_DATA, sid, data))

        async def pump():
            """Wait for the next DATA for our stream and feed it to TLS. False when the stream closed."""
            while True:
                left = timeout - (time.monotonic() - t0)
                if left <= 0:
                    raise asyncio.TimeoutError
                t, s_, p_ = await self._recv(left)
                if s_ != sid:
                    continue
                if t == T_DATA:
                    inc.write(p_)
                    return True
                if t == T_CLOSE:
                    self._close_reason = CLOSE_REASONS.get(p_[0], hex(p_[0])) if p_ else "closed"
                    inc.write_eof()
                    return False

        self._close_reason = None
        try:
            while True:                                   # TLS handshake
                try:
                    tls.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    await flush()
                    if not await pump():
                        return None, b"", self._close_reason or "closed during TLS", time.monotonic() - t0
            tls.write(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (wisp-checker)\r\n"
                      f"Accept: text/html,*/*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode())
            await flush()
            body = bytearray()
            while len(body) < max_bytes:
                try:
                    chunk = tls.read(65536)
                    if not chunk:
                        break
                    body += chunk
                    continue
                except ssl.SSLWantReadError:
                    pass
                except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                    break
                if not await pump():
                    try:
                        body += tls.read(65536)
                    except Exception:
                        pass
                    break
            m = re.match(rb"HTTP/1\.[01] (\d{3})", bytes(body[:20]))
            return (int(m.group(1)) if m else None), bytes(body), None, time.monotonic() - t0
        except ssl.SSLCertVerificationError:
            return None, b"", "bad certificate (traffic tampered with?)", time.monotonic() - t0
        except ssl.SSLError as e:
            return None, b"", f"TLS error: {e.reason or e}", time.monotonic() - t0
        except (asyncio.TimeoutError, ConnectionError):
            return None, b"", self._close_reason or "timeout", time.monotonic() - t0
        finally:
            try:
                await self.ws.send_bytes(pkt(T_CLOSE, sid, b"\x02"))
            except Exception:
                pass


async def site_test(conn, site, timeout=15, expect=None):
    """Load https://<site>/ through the tunnel and check it's the real page (its HTML must contain
    `expect`, default: the site's first name label, e.g. 'cuberealm'). Returns a small dict."""
    site = site.strip().removeprefix("https://").removeprefix("http://").strip("/")
    host, _, path = site.partition("/")
    expect = (expect or host.split(".")[0]).lower().encode()
    path = "/" + path
    for _ in range(3):                                    # follow up to 2 redirects on the same scheme
        code, body, err, el = await conn.https_get(host, path, timeout)
        if code in (301, 302, 303, 307, 308):
            loc = re.search(rb"\r\n[Ll]ocation:\s*(\S+)", body)
            if loc:
                nxt = urljoin(f"https://{host}{path}", loc.group(1).decode(errors="ignore"))
                if nxt.startswith("https://"):
                    host, path = host_of(nxt), urlparse(nxt).path or "/"
                    continue
        break
    head, _, html = body.partition(b"\r\n\r\n")
    title = re.search(rb"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    title = title.group(1).decode("utf-8", "replace").strip()[:80] if title else None
    blocked = bool(re.search(rb"blocked|access denied|forbidden|not allowed|filtered", html[:5000], re.I)) and code != 200
    real = expect in html.lower()
    ok = code == 200 and len(html) > 500 and not blocked and real
    return {"ok": int(ok), "code": code, "ms": int(el * 1000), "bytes": len(html), "title": title,
            "error": err or (None if ok else ("blocked page" if blocked else f"HTTP {code}" if code and code != 200
                                              else "wrong page (filtered?)" if code == 200 else "no response"))}


async def check_server(session, url, bench_mb=0, timeout=8, site=None, expect=None):
    r = {"url": url, "up": 0}
    try:
        t0 = time.monotonic()
        async with session.ws_connect(url, timeout=timeout, heartbeat=None, max_msg_size=0) as ws:
            c = WispConn(ws)
            await c.handshake(timeout)
            r.update(up=1, version=c.version, buffer=c.buffer, latency_ms=int((time.monotonic() - t0) * 1000),
                     motd=c.motd, auth=c.auth_required)
            if c.auth_required:                   # password/key protected: it's Wisp, but not usable
                r["up"], r["error"] = 0, "auth required"
                return r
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

            if site:
                try:
                    r["site"] = await site_test(c, site, timeout=max(timeout, 15), expect=expect)
                except Exception as e:                   # never let the site test hide the server result
                    r["site"] = {"ok": 0, "code": None, "ms": None, "bytes": 0, "title": None,
                                 "error": f"{type(e).__name__}: {e}"[:80]}

            r["throttled"] = int("throttled" in reasons)
    except PermissionError as e:
        r.update(up=0, auth=1, error=str(e))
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
CREATE TABLE IF NOT EXISTS expanded (apex TEXT PRIMARY KEY, at REAL);
CREATE TABLE IF NOT EXISTS asked (key TEXT PRIMARY KEY, at REAL);
"""


class Vault:
    def __init__(self, path, all_paths=False):
        self.all_paths = all_paths
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(servers)")}
        for col, typ in (("motd", "TEXT"), ("auth", "INTEGER")):     # upgrade older vaults
            if col not in cols:
                self.db.execute(f"ALTER TABLE servers ADD COLUMN {col} {typ}")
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
               dns_clean=?, throttled=?, speed_mbs=COALESCE(?, speed_mbs), error=?, motd=?, auth=?,
               fails=CASE WHEN ?=1 THEN 0 ELSE fails+1 END WHERE url=?""",
            (now, r.get("up", 0), r.get("version"), r.get("buffer"), r.get("latency_ms"), r.get("tcp"),
             r.get("udp"), r.get("dns_clean"), r.get("throttled"), r.get("speed_mbs"), r.get("error"),
             r.get("motd"), r.get("auth"), r.get("up", 0), r["url"]))

    def due_for_recheck(self, older_than, max_fails=6, limit=500):
        return [u for (u,) in self.db.execute(
            "SELECT url FROM servers WHERE (last_checked IS NULL OR last_checked < ?) AND fails < ? "
            "ORDER BY last_checked LIMIT ?", (time.time() - older_than, max_fails, limit))]

    def up_hosts(self):
        return sorted({host_of(u) for (u,) in self.db.execute("SELECT url FROM servers WHERE up=1")})

    def learned_paths(self, top=12):
        """Paths that real working servers use, most common first (fed back into path guessing)."""
        counts = {}
        for (u,) in self.db.execute("SELECT url FROM servers WHERE up=1"):
            p = urlparse(u).path or "/"
            if p != "/" and len(p) < 40 and not re.search(r"[0-9a-f]{10,}", p):   # skip random one-offs
                counts[p] = counts.get(p, 0) + 1
        return [p for p, _ in sorted(counts.items(), key=lambda x: -x[1])][:top]

    def once(self, key, every_s):
        """True if `key` hasn't been done within every_s seconds (and records it)."""
        row = self.db.execute("SELECT at FROM asked WHERE key=?", (key,)).fetchone()
        if row and time.time() - row[0] < every_s:
            return False
        self.db.execute("INSERT OR REPLACE INTO asked(key, at) VALUES(?,?)", (key, time.time()))
        return True

    def stats(self):
        q = lambda s: self.db.execute(s).fetchone()[0]
        return {
            "sites": q("SELECT COUNT(*) FROM sites"),
            "proxy_sites": q("SELECT COUNT(*) FROM sites WHERE is_proxy=1"),
            "servers": q("SELECT COUNT(*) FROM servers"),
            "hosts_up": len(self.up_hosts()),
            "up": q("SELECT COUNT(*) FROM servers WHERE up=1"),
            "udp": q("SELECT COUNT(*) FROM servers WHERE up=1 AND udp=1"),
            "dns_clean": q("SELECT COUNT(*) FROM servers WHERE up=1 AND dns_clean=1"),
            "no_throttle": q("SELECT COUNT(*) FROM servers WHERE up=1 AND throttled=0"),
            "v2": q("SELECT COUNT(*) FROM servers WHERE up=1 AND version NOT IN ('1')"),
            "auth": q("SELECT COUNT(*) FROM servers WHERE auth=1"),
            "top_speed": q("SELECT COALESCE(MAX(speed_mbs),0) FROM servers WHERE up=1"),
        }

    def export(self, json_path, txt_path):
        cols = ["url", "version", "buffer", "latency_ms", "tcp", "udp", "dns_clean", "throttled",
                "speed_mbs", "motd", "source", "last_checked"]
        rows, seen = [], set()
        for r in self.db.execute(f"SELECT {','.join(cols)} FROM servers WHERE up=1 "
                                 "ORDER BY COALESCE(speed_mbs,0) DESC, latency_ms ASC"):
            row = dict(zip(cols, r))
            h = host_of(row["url"])
            if h in seen and not self.all_paths:     # one URL per server: the fastest path
                continue
            seen.add(h)
            rows.append(row)
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=1)
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("".join(r["url"] + "\n" for r in rows))
        return len(rows)

    def commit(self):
        self.db.commit()


# =============================================================== the pipeline

# Paths real servers use. Tried only on sites already confirmed to be proxies.
COMMON_PATHS = ["/wisp/", "/wispr/", "/w/", "/ws/", "/wi/", "/socket/", "/api/", "/epoxy/",
                "/scramjet/wisp/", "/wisp-vps/"]

# Shared hosting: each subdomain is a separate owner, so never expand these by apex.
SHARED_APEXES = ("vercel.app", "workers.dev", "pages.dev", "github.io", "onrender.com", "fly.dev",
                 "koyeb.app", "netlify.app", "amazonaws.com", "cloudfront.net", "web.app",
                 "firebaseapp.com", "wasmer.app", "railway.app", "up.railway.app", "glitch.me",
                 "replit.app", "repl.co", "herokuapp.com", "deno.dev", "surge.sh", "qzz.io",
                 "indevs.in", "mydns.se", "ovh.us", "duckdns.org", "trycloudflare.com", "edgeone.dev",
                 # free dynamic-DNS / free-subdomain services (thousands of unrelated users)
                 "ooguy.com", "camdvr.org", "dynu.net", "freeddns.org", "mywire.org", "kozow.com", "theworkpc.com",
                 "giize.com", "gleeze.com", "accesscam.org", "casacam.net", "ddnsfree.com", "ddnsgeek.com",
                 "loseyourip.com", "webredirect.org", "no-ip.org", "ddns.net", "hopto.org", "zapto.org",
                 "sytes.net", "serveftp.com", "servebeer.com", "afraid.org", "mooo.com", "eu.org", "us.kg",
                 "is-a.dev", "js.org", "pp.ua", "dpdns.org", "nyc.mn", "xx.kg")

GITHUB_REPO_QUERIES = [
    "wisp proxy", "scramjet", "scramjet proxy", "ultraviolet proxy", "interstellar proxy", "epoxy transport",
    "bare-mux", "libcurl-transport", "web proxy unblocker", "unblocked games proxy", "rammerhead",
    "nebula proxy", "holy unblocker", "anura os", "wisp-server", "wisp server", "proxy site school",
    "unblocker", "unblocked games", "math site proxy", "study site proxy", "lazylist", "browser in browser proxy",
    "topic:scramjet", "topic:ultraviolet", "topic:wisp", "topic:web-proxy", "topic:unblocker",
    "topic:proxy-site", "topic:unblocked-games",
]
# Popular proxy projects: their forks are full of deployed copies with the live URL as homepage.
GITHUB_FORK_SOURCES = [
    "titaniumnetwork-dev/Holy-Unblocker", "QuiteAFancyEmerald/Holy-Unblocker", "UseInterstellar/Interstellar",
    "NebulaServices/Nebula", "titaniumnetwork-dev/Ultraviolet-App", "MercuryWorkshop/scramjet",
    "MercuryWorkshop/scramjet-app", "MercuryWorkshop/anuraOS", "Ruby-Network/ruby", "rm250/huzzah",
    "UseDoge/Doge-Unblocker", "Shadow-Network/Shadow", "Metallic-Web/metallic",
]
GITHUB_CODE_QUERIES = ['"wss://" "/wisp/"', 'wisp "wss://" path:config', '"/wisp/" scramjet',
                       '"wisp:" "wss://"', '"setTransport" "wss://"', '"wispUrl" "wss://"']
SEARCH_QUERIES = [
    "ultraviolet proxy", "scramjet proxy", "interstellar proxy", "wisp proxy server", "unblocked proxy site",
    "web proxy unblocker", "rammerhead proxy", "unblocked games proxy", "proxy site for school",
    "nebula proxy", "holy unblocker", "best lazylist proxy links", "free wisp server", "wss wisp server list",
    "unblocked games 2026", "math website unblocked games", "scramjet instance", "proxy links discord",
]


def apex_of(host):
    parts = host.split(".")
    # 2-letter country TLD with a short category label (co.uk, com.br, inf.br, net.au ...) is a public suffix
    if len(parts) >= 3 and len(parts[-1]) == 2 and len(parts[-2]) <= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class Hunter:
    def __init__(self, args):
        self.a = args
        self.vault = Vault(args.db, getattr(args, "all_paths", False))
        self.crawl_q = asyncio.Queue(maxsize=100_000)
        self.probe_q = asyncio.Queue(maxsize=100_000)
        self.expand_q = asyncio.Queue()
        self.queued_sites, self.queued_probes = set(), set()
        self.host_sems = {}
        self.busy = 0
        self.idle_since = None
        self.counters = {"pages": 0, "scripts": 0, "probes": 0, "found_up": 0, "ct_certs": 0}
        self.new_by_source = {}
        self.started = time.time()
        self.gh_token = os.environ.get("GITHUB_TOKEN")
        self.brave_key = os.environ.get("BRAVE_API_KEY")
        self.urlscan_key = os.environ.get("URLSCAN_API_KEY")

    # ---------- idle-aware sleeping: sources wake up early when the pipeline runs dry
    def idle(self):
        return self.crawl_q.empty() and self.probe_q.empty() and self.busy == 0

    async def nap(self, minutes, min_minutes=5):
        t0 = time.time()
        while time.time() - t0 < minutes * 60:
            await asyncio.sleep(15)
            if (time.time() - t0 > min_minutes * 60 and self.idle_since
                    and time.time() - self.idle_since > 90):
                return

    async def idle_watch(self):
        while True:
            await asyncio.sleep(5)
            if self.idle():
                self.idle_since = self.idle_since or time.time()
            else:
                self.idle_since = None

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
            return False
        key, target = self.site_key(url)
        if not key or key in self.queued_sites or (not force and self.vault.site_seen(key)):
            return False
        self.queued_sites.add(key)
        self.vault.add_site(key, source)
        kind = source.split(":")[0]
        self.new_by_source[kind] = self.new_by_source.get(kind, 0) + 1
        try:
            self.crawl_q.put_nowait((target, depth, source))
        except asyncio.QueueFull:
            return False
        return True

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

    def queue_expand(self, host):
        """Look up sibling subdomains of a confirmed proxy/server domain in certificate logs."""
        apex = apex_of(host)
        if any(apex == s or apex.endswith("." + s) for s in SHARED_APEXES) or re.match(r"^[\d.]+$", host):
            return
        if self.vault.db.execute("SELECT 1 FROM expanded WHERE apex=?", (apex,)).fetchone():
            return
        self.vault.db.execute("INSERT OR IGNORE INTO expanded(apex, at) VALUES(?,?)", (apex, time.time()))
        self.expand_q.put_nowait(apex)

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
            self.busy += 1
            try:
                await self.crawl_one(session, url, depth, source)
            except Exception as e:
                print(f"[crawl] {url}: {type(e).__name__}")
            finally:
                self.busy -= 1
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
                self.queue_site(f"https://{host_of(w)}/", depth + 1, f"server:{key}")   # server homepages list users
        if found["proxy"] and not static_host and host not in self.vault.up_hosts():
            # paths found in the code first, then paths real servers use
            paths = list(found["paths"])[:8]
            guesses = 0
            for p in dict.fromkeys(self.vault.learned_paths() + COMMON_PATHS):   # learned paths first
                if guesses >= self.a.guess_paths:
                    break
                if p not in paths:
                    paths.append(p)
                    guesses += 1
            for p in paths:
                self.queue_probe(f"wss://{host}{p}", f"path:{host}")
            self.queue_expand(host)
        for h in found["hosts"]:                      # decoded server hostnames
            self.queue_probe(f"wss://{h}/wisp/", f"decoded:{key}")
            self.queue_site(f"https://{h}/", depth + 1, f"decoded:{key}")
        if found["proxy"] and depth < self.a.depth:   # snowball only from real proxy sites
            for l in list(found["links"])[:80]:
                self.queue_site(l, depth + 1, f"snowball:{key}")
        if depth < self.a.depth:                      # encoded wrappers (lazylists) -> their targets
            for l in list(found["hidden_links"])[:150]:
                self.queue_site(l, depth + 1, f"hidden:{key}")

    # ---------- probe worker
    async def probe_worker(self, session):
        while True:
            url, source = await self.probe_q.get()
            self.busy += 1
            try:
                r = await check_server(session, url, self.a.bench_mb)
                self.counters["probes"] += 1
                if r["up"] or r.get("auth") or self.vault.server_seen(url):
                    self.vault.save_server(r, source)
                if r["up"]:
                    self.counters["found_up"] += 1
                    feats = ",".join(k for k in ("tcp", "udp", "dns_clean") if r.get(k))
                    print(f"[+] {url}  v{r.get('version')} buf={r.get('buffer')} "
                          f"{r.get('latency_ms')}ms [{feats}]"
                          + (f" {r['speed_mbs']}MB/s" if r.get("speed_mbs") else "")
                          + (f"  motd: {r['motd'][:60]!r}" if r.get("motd") else "") + f"  <- {source}")
                    h = host_of(url)
                    self.queue_site(f"https://{h}/", 1, f"server:{h}")   # server homepage
                    self.queue_expand(h)
                elif r.get("auth"):
                    print(f"[🔒] {url}  Wisp v{r.get('version')} but needs a password  <- {source}")
            finally:
                self.busy -= 1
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
                        wait = max(5, min(300, reset - time.time()))
                        print(f"[gh] rate limited, waiting {int(wait)}s"
                              + ("" if self.gh_token else " (set GITHUB_TOKEN to avoid this)"))
                        await asyncio.sleep(wait)
                        continue
                    return None
            except Exception:
                await asyncio.sleep(5)
        return None

    def _gh_homepage(self, repo, source):
        hp = (repo.get("homepage") or "").strip()
        if hp:
            return self.queue_site(hp if hp.startswith("http") else "https://" + hp, 0, source)
        # GitHub Pages deployments often have no homepage set
        if repo.get("has_pages"):
            owner = repo.get("owner", {}).get("login", "").lower()
            name = repo.get("name", "")
            if owner:
                url = f"https://{owner}.github.io/" if name.lower() == f"{owner}.github.io" else f"https://{owner}.github.io/{name}/"
                return self.queue_site(url, 0, source)
        return False

    async def source_github(self, session):
        pause = 2.2 if self.gh_token else 6.5
        sweep = 0
        while True:
            sweep += 1
            before = self.new_by_source.get("github", 0)
            since = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 21 * 86400))
            for q in GITHUB_REPO_QUERIES:
                # alternate sort orders and a "recently created" pass so each sweep sees different repos
                for sort, extra in (("updated", ""), ("stars", ""), ("updated", f" created:>{since}")):
                    for page in range(1, 4 if self.gh_token else 2):
                        d = await self.gh(session, "/search/repositories",
                                          {"q": q + extra, "per_page": 100, "page": page, "sort": sort})
                        items = (d or {}).get("items", [])
                        for repo in items:
                            self._gh_homepage(repo, "github:repo")
                        await asyncio.sleep(pause)
                        if len(items) < 100:
                            break
            for full in GITHUB_FORK_SOURCES:
                for page in range(1, 11 if self.gh_token else 3):
                    d = await self.gh(session, f"/repos/{full}/forks",
                                      {"per_page": 100, "page": page, "sort": "newest"})
                    if not isinstance(d, list) or not d:
                        break
                    for repo in d:
                        self._gh_homepage(repo, "github:fork")
                    await asyncio.sleep(0.8 if self.gh_token else 2)
            if self.gh_token:
                for q in GITHUB_CODE_QUERIES:
                    for page in range(1, 6):
                        d = await self.gh(session, "/search/code", {"q": q, "per_page": 100, "page": page},
                                          accept="application/vnd.github.text-match+json")
                        items = (d or {}).get("items", [])
                        for it in items:
                            for m in it.get("text_matches", []):
                                for w in WSS_RE.findall(m.get("fragment", "")):
                                    self.queue_probe(w, "github:code")
                            repo = it.get("repository", {})
                            if repo.get("full_name"):
                                # the repo that contains the URL may itself be a deployed proxy
                                rd = await self.gh(session, f"/repos/{repo['full_name']}", {})
                                if rd:
                                    self._gh_homepage(rd, "github:code")
                        await asyncio.sleep(7)                 # code search: 10 requests/min
                        if len(items) < 100:
                            break
            print(f"[gh] sweep {sweep} done: +{self.new_by_source.get('github', 0) - before} new sites")
            await self.nap(self.a.github_every)

    async def source_search(self, session):
        while True:
            before = self.new_by_source.get("search", 0)
            ddg_empty = 0
            for q in SEARCH_QUERIES:
                if self.brave_key:
                    for off in range(5):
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
                for off in (0, 30, 60):
                    try:
                        async with session.post("https://html.duckduckgo.com/html/", data={"q": q, "s": str(off)},
                                                timeout=aiohttp.ClientTimeout(total=15)) as r:
                            html = await r.text(errors="ignore")
                    except Exception:
                        html = ""
                    links = re.findall(r"""uddg=([^&"']+)""", html)
                    if not links:
                        ddg_empty += 1
                        break
                    for m in links:
                        self.queue_site(unquote(m), 0, "search:ddg")
                    await asyncio.sleep(5)
            if ddg_empty >= len(SEARCH_QUERIES) - 1:
                print("[search] DuckDuckGo returned nothing (probably rate-limiting you). "
                      "Set BRAVE_API_KEY for reliable search.")
            print(f"[search] sweep done: +{self.new_by_source.get('search', 0) - before} new sites")
            await self.nap(self.a.search_every)

    async def crtsh(self, session, query):
        try:
            async with session.get("https://crt.sh/", params={"q": query, "output": "json", "exclude": "expired"},
                                   timeout=aiohttp.ClientTimeout(total=90)) as r:
                return await r.json(content_type=None) if r.status == 200 else []
        except Exception:
            return []

    def ct_keywords(self):
        kws = ["unblock", "proxy", "wisp", "scramjet", "ultraviolet", "interstellar", "rammerhead", "lazylist"]
        if self.a.ct_broad:   # proxy sites often hide behind study-sounding names; much noisier
            kws += ["study", "math", "learn", "edu", "class", "tutor", "homework", "school"]
        return kws

    async def source_crtsh(self, session):
        while True:
            before = self.new_by_source.get("ct", 0)
            for kw in self.ct_keywords():
                rows = await self.crtsh(session, f"%{kw}%")
                rows.sort(key=lambda x: x.get("entry_timestamp", ""), reverse=True)
                for row in rows[: self.a.crt_per_keyword]:
                    for name in row.get("name_value", "").split("\n"):
                        name = name.strip().lstrip("*.").lower()
                        if DOMAIN_RE.match(name):
                            self.queue_site(f"https://{name}/", 0, f"ct:{kw}")
                await asyncio.sleep(3)
            print(f"[ct] crt.sh sweep done: +{self.new_by_source.get('ct', 0) - before} new sites")
            await self.nap(self.a.crt_every)

    async def expand_worker(self, session):
        """Sibling subdomains of confirmed proxy domains (shadow-3.example.net -> shadow-1, shadow-2 ...)."""
        while True:
            apex = await self.expand_q.get()
            rows = await self.crtsh(session, f"%.{apex}")
            rows.sort(key=lambda x: x.get("entry_timestamp", ""), reverse=True)     # newest first
            names = []
            for row in rows:
                for name in row.get("name_value", "").split("\n"):
                    name = name.strip().lstrip("*.").lower()
                    if DOMAIN_RE.match(name) and name.endswith(apex) and name not in names:
                        names.append(name)
            shared = len(names) > self.a.max_siblings
            n = sum(self.queue_site(f"https://{name}/", 1, f"subdomain:{apex}")
                    for name in names[: (self.a.max_siblings // 2 if shared else len(names))])
            if n:
                print(f"[sub] {apex}: +{n} sibling subdomains"
                      + (f" (newest only: {len(names)} total looks like a shared provider)" if shared else ""))
            await asyncio.sleep(6)

    async def source_urlscan(self, session):
        """urlscan.io records which WebSocket servers each scanned page connected to.
        Asking 'which pages connected to <known wisp server>' finds the proxy sites that use it."""
        headers = {"API-Key": self.urlscan_key} if self.urlscan_key else {}
        while True:
            before = self.new_by_source.get("urlscan", 0)
            queries = ["websockets.urls:/.*\\/wisp\\/.*/", "page.title:scramjet", "page.title:interstellar"]
            queries += [f"domain:{h} AND NOT page.domain:{h}" for h in self.vault.up_hosts()]
            for q in queries:
                if not self.vault.once(f"urlscan:{q}", self.a.urlscan_every * 60):
                    continue
                try:
                    async with session.get("https://urlscan.io/api/v1/search/", params={"q": q, "size": 100},
                                           headers=headers, timeout=aiohttp.ClientTimeout(total=30)) as r:
                        if r.status == 429:
                            print("[urlscan] rate limited; pausing 10 min"
                                  + ("" if self.urlscan_key else " (a free URLSCAN_API_KEY raises the limit)"))
                            await asyncio.sleep(600)
                            continue
                        data = await r.json() if r.status == 200 else {}
                except Exception:
                    data = {}
                for res in data.get("results", []):
                    page = res.get("page", {})
                    if page.get("url"):
                        self.queue_site(page["url"], 0, "urlscan")
                await asyncio.sleep(4 if self.urlscan_key else 12)
            print(f"[urlscan] sweep done: +{self.new_by_source.get('urlscan', 0) - before} new sites")
            await self.nap(30)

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
                    self.queue_site(l, 0, f"feed:{host_of(feed)}")
                for h in found["hosts"]:
                    self.queue_site(f"https://{h}/", 0, f"feed:{host_of(feed)}")
            await self.nap(self.a.feeds_every, min_minutes=3)

    async def source_seeds(self):
        for path in self.a.seeds or []:
            with open(path, encoding="utf-8") as f:
                for l in f:
                    l = l.strip().rstrip(",").strip().strip("\"'")   # also accepts wss.txt's  "wss://...",  format
                    if not l or l.startswith(("#", "//")) or " " in l or l.endswith(":"):   # comments, headings
                        continue
                    if l.startswith(("ws://", "wss://")):
                        self.queue_probe(l, "seed", force=True)
                        self.queue_site(f"https://{host_of(l)}/", 0, "seed")
                    else:
                        self.queue_site(l if l.startswith("http") else "https://" + l, 0, "seed", force=True)

    async def recheck_loop(self):
        while True:
            for url in self.vault.due_for_recheck(self.a.recheck_every * 60):
                self.queue_probe(url, "recheck", force=True)
            self.queued_probes.clear()      # allow re-probing on the next cycle
            await asyncio.sleep(60)

    async def recrawl_loop(self):
        """Re-crawl known proxy sites periodically (sooner when idle); their configs and server lists change."""
        while True:
            await self.nap(self.a.recrawl_every, min_minutes=15)
            hosts = [h for (h,) in self.vault.db.execute(
                "SELECT host FROM sites WHERE is_proxy=1 AND (last_crawled IS NULL OR last_crawled < ?)",
                (time.time() - 30 * 60,))]
            self.queued_sites.difference_update(hosts)
            for h in hosts:
                self.queue_site(f"https://{h}/" + ("index.html" if "amazonaws.com/" in h else ""), 0, "recrawl",
                                force=True)
            if hosts:
                print(f"[recrawl] re-reading {len(hosts)} proxy sites")

    async def stats_loop(self):
        last, last_t = dict(self.counters), time.time()
        while True:
            await asyncio.sleep(self.a.stats_every)
            self.vault.commit()
            s = self.vault.stats()
            n = self.vault.export(self.a.out_json, self.a.out_txt)
            now = time.time()
            per_h = lambda k: (self.counters[k] - last[k]) * 3600 / max(1, now - last_t)   # current rate
            c = self.counters
            src = " ".join(f"{k}:{v}" for k, v in sorted(self.new_by_source.items(), key=lambda x: -x[1]))
            state = f"idle {int(now - self.idle_since)}s, sources waking soon" if self.idle_since else "working"
            print(f"\n=== vault: {s['hosts_up']} servers up ({s['up']} working URLs, {s['udp']} UDP, {s['dns_clean']} DNS-clean, "
                  f"{s['no_throttle']} no-throttle, v2: {s['v2']}, locked: {s['auth']}, top {s['top_speed']} MB/s) | "
                  f"sites {s['sites']} ({s['proxy_sites']} proxy)")
            print(f"    now: {per_h('pages'):.0f} pages/h, {per_h('scripts'):.0f} js/h, {per_h('probes'):.0f} probes/h"
                  + (f", {per_h('ct_certs'):.0f} CT certs/h" if self.a.certstream else "")
                  + f" | queues: crawl {self.crawl_q.qsize()} probe {self.probe_q.qsize()} "
                  f"expand {self.expand_q.qsize()} | {state}")
            print(f"    new sites by source: {src or '-'} | exported {n} -> {self.a.out_txt}\n")
            last, last_t = dict(self.counters), now

    async def run(self):
        conn = aiohttp.TCPConnector(limit=self.a.crawlers + self.a.probers + 30, ttl_dns_cache=300)
        headers = {"User-Agent": "Mozilla/5.0 (wisp-hunter)"}
        async with aiohttp.ClientSession(connector=conn, headers=headers) as session:
            await self.source_seeds()
            tasks = [asyncio.create_task(self.crawl_worker(session)) for _ in range(self.a.crawlers)]
            tasks += [asyncio.create_task(self.probe_worker(session)) for _ in range(self.a.probers)]
            tasks += [asyncio.create_task(x) for x in (
                self.recheck_loop(), self.recrawl_loop(), self.stats_loop(), self.idle_watch(),
                self.expand_worker(session))]
            if not self.a.no_github:
                tasks.append(asyncio.create_task(self.source_github(session)))
            if not self.a.no_search:
                tasks.append(asyncio.create_task(self.source_search(session)))
            if not self.a.no_crt:
                tasks.append(asyncio.create_task(self.source_crtsh(session)))
            if not self.a.no_urlscan:
                tasks.append(asyncio.create_task(self.source_urlscan(session)))
            if self.a.certstream:
                tasks.append(asyncio.create_task(self.source_certstream(session)))
            if self.a.feeds:
                tasks.append(asyncio.create_task(self.source_feeds(session)))
            keys = [k for k, v in (("GitHub", self.gh_token), ("Brave", self.brave_key),
                                   ("urlscan", self.urlscan_key)) if v]
            print(f"[*] hunter v2 running: {self.a.crawlers} crawlers, {self.a.probers} probers. "
                  f"API keys: {', '.join(keys) or 'none (add GITHUB_TOKEN for much better results)'}. Ctrl+C to stop.")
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
    ap.add_argument("--depth", type=int, default=3, help="snowball hops from proxy sites")
    ap.add_argument("--max-scripts", type=int, default=40, help="JS files fetched per site")
    ap.add_argument("--guess-paths", type=int, default=6, help="common Wisp paths tried on confirmed proxy sites")
    ap.add_argument("--max-siblings", type=int, default=60,
                    help="if a domain has more subdomains than this it's treated as shared; only the newest half are crawled")
    ap.add_argument("--bench-mb", type=int, default=0, help="speed test size (0=off, 1 or 10). Uses the server's bandwidth.")
    ap.add_argument("--certstream", action="store_true", help="also read a live CertStream feed")
    ap.add_argument("--certstream-url", default="wss://certstream.calidog.io/")
    ap.add_argument("--ct-broad", action="store_true", help="add study/math/edu-style CT keywords (noisy)")
    ap.add_argument("--crt-per-keyword", type=int, default=300)
    ap.add_argument("--no-github", action="store_true")
    ap.add_argument("--no-search", action="store_true")
    ap.add_argument("--no-crt", action="store_true")
    ap.add_argument("--no-urlscan", action="store_true")
    ap.add_argument("--github-every", type=int, default=60, help="max minutes between GitHub sweeps")
    ap.add_argument("--search-every", type=int, default=120, help="max minutes between search sweeps")
    ap.add_argument("--crt-every", type=int, default=30, help="max minutes between crt.sh sweeps")
    ap.add_argument("--urlscan-every", type=int, default=360, help="minutes before repeating a urlscan query")
    ap.add_argument("--feeds-every", type=int, default=30)
    ap.add_argument("--recheck-every", type=int, default=30, help="minutes between server re-tests")
    ap.add_argument("--recrawl-every", type=int, default=120, help="max minutes between proxy-site re-crawls")
    ap.add_argument("--stats-every", type=int, default=60, help="seconds between stats/export")
    ap.add_argument("--export-only", action="store_true")
    ap.add_argument("--all-paths", action="store_true", help="export every working path, not just one URL per server")
    a = ap.parse_args()

    if a.export_only:
        v = Vault(a.db, a.all_paths)
        print(json.dumps(v.stats(), indent=1))
        print(f"exported {v.export(a.out_json, a.out_txt)} servers")
        return
    try:
        asyncio.run(Hunter(a).run())
    except KeyboardInterrupt:
        print("\nstopped; vault saved.")


if __name__ == "__main__":
    main()
