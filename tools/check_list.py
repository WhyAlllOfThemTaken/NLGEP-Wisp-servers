#!/usr/bin/env python3
"""
check_list.py - re-test every server in wispserverlist.txt and publish the results.

Writes:
  servers.json   full results for every server (status, latency, buffer, TCP/UDP/DNS-clean, uptime history)
  alive.txt      just the working URLs, fastest first (one per line, easy to fetch from a proxy)
  README.md      rewrites the table between <!-- SERVERS:START --> and <!-- SERVERS:END -->

The server list itself is never changed: servers that go down stay listed and show as down,
so a temporary outage doesn't drop them. Remove dead ones by hand.

Usage (from the repo root):
  pip install aiohttp
  python tools/check_list.py
"""
import asyncio
import datetime as dt
import json
import os
import sys

import aiohttp

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wisp_hunter import check_server  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# the server list: wispserverlist.txt (plain, one per line), or the older wss.txt
WSS_TXT = next((os.path.join(ROOT, f) for f in ("wispserverlist.txt", "wss.txt")
                if os.path.exists(os.path.join(ROOT, f))), os.path.join(ROOT, "wispserverlist.txt"))
JSON_OUT = os.path.join(ROOT, "servers.json")
ALIVE_OUT = os.path.join(ROOT, "alive.txt")
README = os.path.join(ROOT, "README.md")
START, END = "<!-- SERVERS:START -->", "<!-- SERVERS:END -->"
HISTORY = 28          # keep the last 28 checks (7 days at every 6 hours)
# Real page-load test: every working server loads this site over HTTPS through the tunnel.
SITE = os.environ.get("SITE_TEST", "cuberealm.io").strip()
SITE_EXPECT = os.environ.get("SITE_EXPECT", SITE.split(".")[0]).lower()   # text the real page must contain
ATTEMPTS = 2          # a server only counts as down if it fails twice in a row


def read_list():
    urls = []
    with open(WSS_TXT, encoding="utf-8") as f:
        for line in f:
            u = line.strip().rstrip(",").strip().strip("\"'")
            if u.startswith(("ws://", "wss://")) and u not in urls:
                urls.append(u)
    return urls


def load_previous():
    try:
        with open(JSON_OUT, encoding="utf-8") as f:
            return {s["url"]: s for s in json.load(f).get("servers", [])}
    except Exception:
        return {}


async def check_all(urls):
    sem = asyncio.Semaphore(10)
    async with aiohttp.ClientSession(headers={"User-Agent": "NLGEP-Wisp-servers checker"}) as session:
        async def one(u):
            async with sem:
                r = {}
                for _ in range(ATTEMPTS):
                    r = await check_server(session, u, timeout=10, site=SITE or None)
                    if r.get("up"):
                        break
                    await asyncio.sleep(2)
                return r
        return await asyncio.gather(*(one(u) for u in urls))


def site_result(r):
    st = r.get("site")
    if not st:
        return None
    ok = bool(st.get("ok")) and SITE_EXPECT in ((st.get("title") or "") + " " + SITE).lower()
    return {"site": SITE, "ok": int(ok), "code": st.get("code"), "ms": st.get("ms"),
            "title": st.get("title"), "error": None if ok else (st.get("error") or "wrong page")}


def yes(v):
    return "✅" if v == 1 else ("❌" if v == 0 else "–")


def site_cell(s):
    st = s.get("site")
    if not st or s.get("up") != 1:
        return "–"
    return f"✅ {st['ms'] / 1000:.1f}s" if st.get("ok") else f"❌ {st.get('error') or ''}".strip()


def build_table(servers, checked_at):
    up = [s for s in servers if s.get("up") == 1]
    site_ok = sum(1 for s in up if (s.get("site") or {}).get("ok"))
    lines = [
        f"**{len(up)} / {len(servers)} working** · UDP: {sum(1 for s in up if s.get('udp'))} · "
        f"DNS-clean: {sum(1 for s in up if s.get('dns_clean'))}"
        + (f" · **load {SITE}: {site_ok}**" if SITE else "") + f" · last checked {checked_at} UTC",
        "",
        f"| Server | Status | Latency | Buffer | TCP | UDP | DNS clean | Loads {SITE or 'site'} | Uptime (7d) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    order = sorted(servers, key=lambda s: ({1: 0, None: 1}.get(s.get("up"), 2),
                                           0 if (s.get("site") or {}).get("ok") else 1,
                                           s.get("latency_ms") or 99999))
    for s in order:
        hist = s.get("history", [])
        uptime = f"{round(100 * sum(hist) / len(hist))}%" if hist else "–"
        lat = f"{s['latency_ms']} ms" if s.get("up") == 1 and s.get("latency_ms") is not None else "–"
        status = {1: "🟢 up", 0: "🔴 down"}.get(s.get("up"), "⏳ not checked yet")
        lines.append(
            f"| `{s['url']}` | {status} | {lat} | {s.get('buffer') or '–'} | "
            f"{yes(s.get('tcp'))} | {yes(s.get('udp'))} | {yes(s.get('dns_clean'))} | {site_cell(s)} | {uptime} |")
    return "\n".join(lines)


def update_readme(table):
    with open(README, encoding="utf-8") as f:
        text = f.read()
    if START not in text or END not in text:
        print("README markers not found; skipping README update")
        return
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    with open(README, "w", encoding="utf-8") as f:
        f.write(f"{head}{START}\n{table}\n{END}{tail}")


def main():
    urls = read_list()
    prev = load_previous()
    results = asyncio.run(check_all(urls))
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M")

    servers = []
    for r in results:
        old = prev.get(r["url"], {})
        hist = (old.get("history", []) + [1 if r.get("up") else 0])[-HISTORY:]
        servers.append({
            "url": r["url"], "up": int(r.get("up", 0)), "version": r.get("version"),
            "buffer": r.get("buffer"), "latency_ms": r.get("latency_ms"), "tcp": r.get("tcp"),
            "udp": r.get("udp"), "dns_clean": r.get("dns_clean"), "throttled": r.get("throttled"),
            "error": r.get("error"), "history": hist,
            "site": site_result(r),
            "last_up": now if r.get("up") else old.get("last_up"),
        })

    with open(JSON_OUT, "w", encoding="utf-8") as f:
        json.dump({"checked_at": now + " UTC", "servers": servers}, f, indent=1, ensure_ascii=False)
    alive = sorted((s for s in servers if s["up"]),
                   key=lambda s: (0 if (s.get("site") or {}).get("ok") else 1, s.get("latency_ms") or 99999))
    with open(ALIVE_OUT, "w", encoding="utf-8") as f:
        f.write("".join(s["url"] + "\n" for s in alive))
    update_readme(build_table(servers, now))
    print(f"{len(alive)}/{len(servers)} working, {sum(1 for x in alive if (x.get('site') or {}).get('ok'))} load {SITE}")
    for x in servers:
        st = x.get("site") or {}
        print(f"  {'UP ' if x['up'] else 'DOWN'} {x['url']:<55} " + (f"{SITE}: {'OK ' + str(st.get('ms')) + 'ms' if st.get('ok') else st.get('error')}" if x['up'] else (x.get('error') or '')))


if __name__ == "__main__":
    main()
