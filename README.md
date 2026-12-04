# NLGEP Wisp Servers

A maintained, **automatically re-tested** list of public [Wisp](https://github.com/MercuryWorkshop/wisp-protocol) servers for prototyping Web/HTML proxies (Scramjet, Ultraviolet, epoxy, libcurl.js), plus the tools used to find and check them.

> ⚠️ **Please don't abuse these servers.** This is a friendly, community project to help developers prototype their Web+HTML proxies before they commit to hosting their own Wisp server or using a free one. Every server here is run by someone else who pays for the bandwidth. If any of these providers contact me saying their server is being abused, I will take this list down or remove their server.
>
> **Server owners:** if you run one of these servers and want it removed, open an issue or contact me and I'll remove it right away.
>
> `wss://wisp.freewisp.org/` is free for anyone to use. If you're building something real, host your own (see [Host your own](#host-your-own)).

Many of these domains are already blocked by most school and work filters.

---

## Contents
- [Use the list](#use-the-list)
- [Server status](#server-status)
- [Find more servers yourself (wisp_hunter)](#find-more-servers-yourself)
- [Re-check the list (check_list)](#re-check-the-list)
- [How a Wisp server is detected](#how-a-wisp-server-is-detected)
- [Host your own](#host-your-own)
- [Files in this repo](#files-in-this-repo)

---

## Use the list

There are three files you can load straight from GitHub:

| File | What's in it | Raw link |
|---|---|---|
| `alive.txt` | Only working servers, fastest first, one per line | `https://raw.githubusercontent.com/WhyAlllOfThemTaken/NLGEP-Wisp-servers/main/alive.txt` |
| `servers.json` | Every server with status, latency, UDP / DNS-clean results and 7-day uptime | `https://raw.githubusercontent.com/WhyAlllOfThemTaken/NLGEP-Wisp-servers/main/servers.json` |
| `wispserverlist.txt` | The full list (working or not), one per line | `https://raw.githubusercontent.com/WhyAlllOfThemTaken/NLGEP-Wisp-servers/main/wispserverlist.txt` |

### Pick a working server automatically (JavaScript)

Drop this into your proxy. It loads the live list, tests servers in order of speed, and uses the first one that answers with a real Wisp handshake.

```js
const LIST = "https://raw.githubusercontent.com/WhyAlllOfThemTaken/NLGEP-Wisp-servers/main/alive.txt";
const FALLBACK = ["wss://wisp.freewisp.org/", "wss://wisp.mercurywork.shop/"];

function isWisp(url, timeout = 4000) {
  return new Promise((resolve) => {
    let done = false, ws;
    const finish = (ok) => { if (!done) { done = true; clearTimeout(t); try { ws.close(); } catch {} resolve(ok); } };
    const t = setTimeout(() => finish(false), timeout);
    try { ws = new WebSocket(url); } catch { return finish(false); }
    ws.binaryType = "arraybuffer";
    ws.onmessage = (e) => {
      // first packet must be CONTINUE (0x03, Wisp v1) or INFO (0x05, Wisp v2) on stream 0
      const b = new Uint8Array(e.data);
      finish(b.length >= 5 && (b[0] === 3 || b[0] === 5) && b[1] === 0 && b[2] === 0 && b[3] === 0 && b[4] === 0);
    };
    ws.onerror = () => finish(false);
  });
}

async function pickWispServer() {
  let list = FALLBACK;
  try {
    const txt = await fetch(LIST, { cache: "no-store" }).then((r) => r.text());
    list = txt.split("\n").map((s) => s.trim()).filter((s) => s.startsWith("wss://")).concat(FALLBACK);
  } catch {}
  for (const url of list) if (await isWisp(url)) return url;
  throw new Error("No Wisp server reachable");
}

// usage:  const wisp = await pickWispServer();
//         await connection.setTransport("/epoxy/index.mjs", [{ wisp }]);
```

> Some servers use non-standard paths like `/wispr/`, `/wi/`, `/socket/` or random strings like `/c30fd5cb2e2c74/`. That's normal: those are disguised Wisp endpoints. Always use the full URL exactly as listed, **including the trailing slash**. Most servers refuse the connection without it.

---

## Server status

The table is updated automatically every 6 hours by a GitHub Action (`.github/workflows/check-servers.yml`). Each server is tested twice before it's marked down.

- **TCP:** can open a normal web connection through it
- **UDP:** supports UDP streams (needed by some games and voice chat)
- **DNS clean:** doesn't block ad and tracker domains. Servers without it use filtering DNS, which can break sites that depend on those domains.
- **Buffer:** the flow-control buffer the server reports (higher is better for big downloads)
- **Loads cuberealm.io:** the server actually loads `https://cuberealm.io/` through the tunnel with real TLS (certificate checked) and returns the real CubeRealm page, not a block or filter page. The number is how long the page took. This tests the website, not the in-game connection.

<!-- SERVERS:START -->
**99 / 108 working** · UDP: 42 · DNS-clean: 88 · **load cuberealm.io: 91** · last checked 2026-12-04 13:27 UTC

| Server | Status | Latency | Buffer | TCP | UDP | DNS clean | Loads cuberealm.io | Uptime (7d) |
|---|---|---|---|---|---|---|---|---|
| `wss://216.128.143.160/wisp/` | 🟢 up | 59 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.3s | 100% |
| `wss://mizumath.com/warp/` | 🟢 up | 112 ms | 128 | ✅ | ❌ | ❌ | ✅ 5.1s | 100% |
| `wss://mizumath.com/wisp/` | 🟢 up | 116 ms | 128 | ✅ | ✅ | ❌ | ✅ 0.1s | 100% |
| `wss://mizumath.com/wispr/` | 🟢 up | 119 ms | 128 | ✅ | ✅ | ❌ | ✅ 0.1s | 100% |
| `wss://lrga.space/wisp/` | 🟢 up | 128 ms | 128 | ✅ | ✅ | ❌ | ✅ 0.3s | 100% |
| `wss://studyworkandmore.uk/wisp/` | 🟢 up | 141 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.2s | 100% |
| `wss://arsenic.smartfoloo.space/wisp/` | 🟢 up | 145 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.3s | 100% |
| `wss://terbiumon.top/wisp/` | 🟢 up | 145 ms | 1048576 | ✅ | ❌ | ✅ | ✅ 0.1s | 100% |
| `wss://hyprproxy.lrga.space/wisp/` | 🟢 up | 147 ms | 128 | ✅ | ✅ | ❌ | ✅ 0.7s | 100% |
| `wss://gointospace.app/wisp/` | 🟢 up | 150 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://truffled.lol/wisp/` | 🟢 up | 150 ms | 65536 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://olive-fun.com/wisp/` | 🟢 up | 152 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.2s | 100% |
| `wss://55gms.com/wisp/` | 🟢 up | 155 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://wisp.zaka.qzz.io/wisp/` | 🟢 up | 157 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 25% |
| `wss://zakaon.top/api/` | 🟢 up | 158 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.4s | 25% |
| `wss://api.zaka13.com/api/` | 🟢 up | 160 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 25% |
| `wss://tinf0il.site/wisp/` | 🟢 up | 161 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.2s | 100% |
| `wss://restorecounselingcenter.org/socket/` | 🟢 up | 174 ms | 128 | ✅ | ❌ | ❌ | ✅ 0.3s | 100% |
| `wss://wisp.baby/` | 🟢 up | 175 ms | 1024 | ✅ | ✅ | ✅ | ✅ 0.2s | 100% |
| `wss://wisp.freewisp.org/` | 🟢 up | 176 ms | 2097152 | ✅ | ❌ | ✅ | ✅ 0.1s | 100% |
| `wss://vps-048449e5.vps.ovh.us/api/` | 🟢 up | 177 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 25% |
| `wss://daydreamx.pro/wisp/` | 🟢 up | 181 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://solra.govt.hu/wisp/` | 🟢 up | 184 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://holywisp.fracit.al/` | 🟢 up | 185 ms | 1024 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://shadow.curesoutpost.com/wisp/` | 🟢 up | 187 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://hf5948e.eclipsecastello.net/wisp/` | 🟢 up | 192 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://bare-server.fly.dev/wisp/` | 🟢 up | 193 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 100% |
| `wss://ao.soccer/wisp/` | 🟢 up | 194 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.2s | 100% |
| `wss://nativegames.net/wisp/` | 🟢 up | 197 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 100% |
| `wss://garbsoftball.com/wisp/` | 🟢 up | 200 ms | 65536 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://invisiproxy.com/wisp/` | 🟢 up | 204 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 100% |
| `wss://hf37beb.gsemma.com/wisp/` | 🟢 up | 210 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://actingoutdoor.com/socket/` | 🟢 up | 212 ms | 128 | ✅ | ❌ | ❌ | ✅ 0.2s | 100% |
| `wss://cdn.dbihm.com/wisp/` | 🟢 up | 212 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://aplusmartialarts-templehills.com/socket/` | 🟢 up | 219 ms | 128 | ✅ | ❌ | ❌ | ✅ 0.2s | 100% |
| `wss://fern.best/wisp/` | 🟢 up | 220 ms | 128 | ✅ | ❌ | ❌ | ✅ 0.2s | 100% |
| `wss://wisp.webmc.fun/` | 🟢 up | 220 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.3s | 100% |
| `wss://definitelyscience.com/wisp/` | 🟢 up | 221 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 100% |
| `wss://prox.t4ctica1yt.workers.dev/wisp/` | 🟢 up | 223 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.7s | 25% |
| `wss://itcode.fyi/api/` | 🟢 up | 223 ms | 128 | ❌ | ❌ | ✅ | ✅ 0.3s | 25% |
| `wss://wisp.webmc.fun/wisp/` | 🟢 up | 234 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.4s | 100% |
| `wss://app-dry-waterfall-5636.fly.dev/wisp/` | 🟢 up | 241 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.2s | 100% |
| `wss://girlspreples.org/wi/` | 🟢 up | 242 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://petezahgames.com/wisp/` | 🟢 up | 243 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 100% |
| `wss://mages.io/wisp/` | 🟢 up | 245 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.3s | 100% |
| `wss://bananadogstore.com/socket/` | 🟢 up | 245 ms | 128 | ✅ | ❌ | ❌ | ✅ 0.2s | 100% |
| `wss://shop.kristenblackburnvolleyballcamps.com/wi/` | 🟢 up | 245 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://wisp.mercurywork.shop/wisp/` | 🟢 up | 248 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.5s | 100% |
| `wss://elkamisd.online/api/` | 🟢 up | 254 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 25% |
| `wss://endiseducation.org/c30fd5cb2e2c74/` | 🟢 up | 258 ms | 1024 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://wisp.mercurywork.shop/` | 🟢 up | 262 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.5s | 100% |
| `wss://classroom.the-game-vault.men/wisp/` | 🟢 up | 262 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://anura.pro/wisp/` | 🟢 up | 265 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 100% |
| `wss://shadow-3.swanndvr.net/wisp/` | 🟢 up | 266 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://bestspark.org/wisp/` | 🟢 up | 266 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.6s | 100% |
| `wss://whatthesigmund.govt.hu/wisp/` | 🟢 up | 268 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://lichology.com/wisp/` | 🟢 up | 270 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.2s | 100% |
| `wss://phonehome.ws4k.net/wisp/` | 🟢 up | 270 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.3s | 100% |
| `wss://wisp.terbiumon.top/wisp/` | 🟢 up | 271 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.3s | 100% |
| `wss://learn.southpadreislandkiteboarding.com/wi/` | 🟢 up | 273 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 100% |
| `wss://linuxontab-net.fly.dev/wisp/` | 🟢 up | 278 ms | 1048576 | ✅ | ✅ | ✅ | ✅ 0.6s | 100% |
| `wss://nathanshadow.govt.hu/wisp/` | 🟢 up | 292 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.1s | 100% |
| `wss://cdn.xn--4k0b710b2to.xyz/wisp/` | 🟢 up | 299 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://civil.quartinal.me/wisp/` | 🟢 up | 306 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.5s | 75% |
| `wss://h6b9916.crazyboulder.org/wisp/` | 🟢 up | 310 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://wisp.chedar.dev/` | 🟢 up | 313 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.4s | 100% |
| `wss://lunaron.top/wisp/` | 🟢 up | 314 ms | 1024 | ✅ | ❌ | ✅ | ✅ 0.1s | 100% |
| `wss://anura.pro/` | 🟢 up | 324 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.4s | 100% |
| `wss://auroa.govt.hu/wisp/` | 🟢 up | 336 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.4s | 100% |
| `wss://h9bd871.govt.hu/wisp/` | 🟢 up | 369 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.1s | 100% |
| `wss://phosphur.etcherfx.dev/wisp/` | 🟢 up | 381 ms | 128 | ✅ | ❌ | ✅ | ✅ 2.3s | 100% |
| `wss://api.scvmath.org/wi/` | 🟢 up | 395 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://holyunblocker.org/wisp/` | 🟢 up | 398 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://explorer.athom.lol/wisp/` | 🟢 up | 405 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.8s | 100% |
| `wss://motor-cycle-part.org/wisp/` | 🟢 up | 408 ms | 128 | ❌ | ❌ | ❌ | ✅ 0.2s | 100% |
| `wss://zaka.indevs.in/api/` | 🟢 up | 454 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.3s | 25% |
| `wss://pgis-wisp.joytree.site/wisp/` | 🟢 up | 480 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.6s | 100% |
| `wss://pgis-wisp.joytree.site/` | 🟢 up | 498 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.8s | 100% |
| `wss://tokyo.new-updates.info/wisp/` | 🟢 up | 534 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.9s | 100% |
| `wss://shasta-dtg.pages.dev/wisp/` | 🟢 up | 561 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.6s | 100% |
| `wss://styhb.govt.hu/sync/` | 🟢 up | 564 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.7s | 100% |
| `wss://shasta-lite.vercel.app/wisp/` | 🟢 up | 568 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.6s | 100% |
| `wss://dify.mystudy.lol/wisp/` | 🟢 up | 599 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.8s | 100% |
| `wss://hurt-agata-liventcord-api-7072e9a6.koyeb.app/` | 🟢 up | 605 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.6s | 100% |
| `wss://edushasta.lol/wisp/` | 🟢 up | 639 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.6s | 100% |
| `wss://boxcasa.net/wi/` | 🟢 up | 640 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://browserjs-production.up.railway.app/wisp/` | 🟢 up | 861 ms | 128 | ✅ | ✅ | ✅ | ✅ 0.9s | 100% |
| `wss://northstar-proxy.vercel.app/wisp/` | 🟢 up | 1098 ms | 128 | ❌ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://superuser-wisp.wasmer.app/` | 🟢 up | 1136 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.1s | 100% |
| `wss://scramjet-template.vercel.app/wisp/` | 🟢 up | 1293 ms | 128 | ❌ | ❌ | ✅ | ✅ 0.2s | 100% |
| `wss://bubberwisp.wasmer.app/wisp/` | 🟢 up | 1523 ms | 128 | ✅ | ❌ | ✅ | ✅ 0.1s | 100% |
| `wss://casadipizzagallowayohio.com/api/` | 🟢 up | 117 ms | 128 | ✅ | ❌ | ✅ | ❌ unreachable | 25% |
| `wss://redproxy.org/wisp/` | 🟢 up | 141 ms | 512 | ❌ | ❌ | ✅ | ❌ network error | 100% |
| `wss://wisp.hiwa1do.workers.dev/wisp/` | 🟢 up | 220 ms | 128 | ❌ | ❌ | ✅ | ❌ unreachable | 100% |
| `wss://admin.proxy.hydrovolter.com/scramjet/wisp/` | 🟢 up | 266 ms | 127 | ✅ | ❌ | ✅ | ❌ ClientConnectionResetError: Cannot write to closing transport | 100% |
| `wss://vela-wisp.onrender.com/` | 🟢 up | 322 ms | 127 | ✅ | ❌ | ✅ | ❌ timeout | 100% |
| `wss://tungtung.best/wisp/` | 🟢 up | 427 ms | 127 | ✅ | ❌ | ✅ | ❌ ClientConnectionResetError: Cannot write to closing transport | 100% |
| `wss://myproxy-zeta.vercel.app/wisp/` | 🟢 up | 892 ms | 127 | ✅ | ❌ | ✅ | ❌ ClientConnectionResetError: Cannot write to closing transport | 100% |
| `wss://dev.ada-access.co.uk/wisp/` | 🟢 up | 4274 ms | 127 | ✅ | ❌ | ✅ | ❌ ClientConnectionResetError: Cannot write to closing transport | 100% |
| `wss://phantom.lol/wisp/` | 🔴 down | – | – | – | – | – | – | 0% |
| `wss://inkmath.adijaya.id/wisp/` | 🔴 down | – | – | – | – | – | – | 0% |
| `wss://t9os.space/wisp-vps/` | 🔴 down | – | – | – | – | – | – | 0% |
| `wss://t9os.space/wisp-mullvad/` | 🔴 down | – | – | – | – | – | – | 0% |
| `wss://luna.loan/wisp/` | 🔴 down | – | – | – | – | – | – | 0% |
| `wss://itcode.vip/api/` | 🔴 down | – | – | – | – | – | – | 0% |
| `wss://zk.mydns.se/api/` | 🔴 down | – | – | – | – | – | – | 0% |
| `wss://turbo.overcookedchicken.org/wisp/` | 🔴 down | – | – | – | – | – | – | 0% |
| `wss://learn.overcookedchicken.org/wisp/` | 🔴 down | – | – | – | – | – | – | 0% |
<!-- SERVERS:END -->

---

## Find more servers yourself

`tools/wisp_hunter.py` is a discovery pipeline that runs continuously. It finds proxy sites, reads their code to pull out the Wisp servers they use (including hidden ones), tests every server, and keeps a database that it re-checks on a timer.

### Where it looks

| Source | How |
|---|---|
| **GitHub** | Repo search with rotating sort orders and a "recently created" pass, topics, **forks of popular proxy projects** (deployed copies with their live URL as homepage), GitHub Pages sites, and code search for hard-coded `wss://` URLs |
| **urlscan.io** | Asks which scanned pages **connected to a known Wisp server**. Each one is a proxy site using that server, and often a backup server too. Also searches for pages with `/wisp/` WebSockets. |
| **Search engines** | DuckDuckGo (no key needed) and Brave Search (optional key) |
| **Certificate logs** | crt.sh keyword searches, **sibling subdomains** of every confirmed proxy domain (finds `shadow-1`, `shadow-2` … from `shadow-3`), plus an optional live CertStream feed |
| **Feeds** | Pages you list in `feeds.txt` (lazylists, link lists), re-fetched every 30 min |
| **Snowball** | Links, iframes and partner pages on confirmed proxy sites, plus each Wisp server's own homepage (many list the sites that use them) |

Every source **wakes up early whenever the queues run dry**, so the hunter never sits idle. On confirmed proxy sites it also tries the paths real servers use (`/wisp/`, `/wispr/`, `/wi/`, `/socket/`, `/api/` …), including paths it **learns** from servers it has already found.

### Hidden servers it can find

Real proxy sites hide their servers. The hunter handles every trick found so far:

- Plain `wss://` URLs in scripts, including backup and region lists
- Config entries with random paths, like `wisp:"/c30fd5cb2e2c74/"`
- Paths built in code, like `location.host + "/wispr/"`
- Server lists stored as base64 **written backwards**
- Proxy files that are base64-encoded HTML inside SVG files (lazylists), which it decodes to reach the real site

### Run it

**Mac**

1. Install Python from [python.org](https://www.python.org/downloads/).
2. **Install Python's certificates (one time).** Without this, every connection fails quietly and you'll see `0 up`:
   ```
   open "/Applications/Python 3.15/Install Certificates.command"
   ```
   Change `3.15` to your Python version if it's different.
3. Download this repo: **Code → Download ZIP**, then unzip it.
4. Open **Terminal** and go into the `tools` folder. Type `cd ` (with a space), drag the `tools` folder into the window, and press Enter.
5. Install the one dependency:
   ```
   python3 -m pip install aiohttp
   ```
   If you get an `externally-managed-environment` error, use `python3 -m pip install --user --break-system-packages aiohttp` instead.
6. Run it:
   ```
   python3 wisp_hunter.py --seeds seeds.txt ../wispserverlist.txt --feeds feeds.txt
   ```
   To keep your Mac from sleeping while it runs, put `caffeinate -i ` in front of that command.

**Windows**

1. Install Python from [python.org](https://www.python.org/downloads/) and **check "Add Python to PATH"** during setup.
2. Download this repo (**Code → Download ZIP**) and unzip it.
3. Open the `tools` folder, click the address bar, type `cmd`, and press Enter.
4. Run:
   ```
   pip install aiohttp
   python wisp_hunter.py --seeds seeds.txt ../wispserverlist.txt --feeds feeds.txt
   ```

### What you'll see

```
[*] hunter running: 40 crawlers, 60 probers. Ctrl+C to stop.
[+] wss://holywisp.fracit.al/  v1 buf=1024 20ms [tcp,udp,dns_clean]  <- js:holywisp.fracit.al
[+] wss://girlspreples.org/wi/  v1 buf=128 1416ms [tcp,dns_clean]  <- js:s3.amazonaws.com/bullbstlol

=== vault: 23 servers (23 up, 11 UDP, 18 DNS-clean, ...) | sites 40 (12 proxy)
```

- `[+]` lines are working servers: version, buffer, latency, the features that passed, and where it found the server.
- Results are saved to `alive.txt` (working URLs) and `alive.json` (with stats) in the `tools` folder, updated every minute.
- Everything is stored in `wisp_vault.db`, so you can stop it with **Ctrl+C** and pick up where you left off.
- `[🔒]` lines are Wisp v2 servers that need a password. They're recorded but never exported.
- The stats block shows **current** rates, **new sites per source** (so you can see which sources are working), and whether it's `working` or `idle` (idle means sources are about to wake up).

### Options

| Option | What it does |
|---|---|
| `GITHUB_TOKEN=ghp_...` (before the command) | **Strongly recommended.** Raises GitHub's limits and turns on code search. Make one at GitHub → Settings → Developer settings → Personal access tokens. It needs no permissions. On Windows: `set GITHUB_TOKEN=ghp_...` first. |
| `BRAVE_API_KEY=...` | Adds Brave Search (free tier at brave.com/search/api) |
| `URLSCAN_API_KEY=...` | Raises urlscan.io limits (free account at urlscan.io). urlscan works without it, just slower. |
| `--guess-paths 6` | How many common Wisp paths to try on each confirmed proxy site |
| `--no-urlscan` / `--no-github` / `--no-search` / `--no-crt` | Turn a source off |
| `--certstream` | Also reads the live certificate feed (about 1,000 new HTTPS sites per second) |
| `--ct-broad` | Adds study-sounding certificate keywords (math, study, edu, class...). Finds disguised sites, but it's much noisier. |
| `--bench-mb 1` | Speed test with a 1 MB download per server. Off by default because it uses the server owner's bandwidth. |
| `--crawlers 40 --probers 60` | How many run at once. Raise them on a fast machine, lower them on school wifi. |
| `--depth 2` | How many link-hops to follow out from proxy sites |
| `--export-only` | Just print stats and rewrite `alive.txt` / `alive.json` from the database |

### Troubleshooting

| Problem | Fix |
|---|---|
| `can't open file ... wisp_hunter.py` | Terminal isn't in the `tools` folder. `cd` into it first (step 4). |
| Prompt shows `quote>` | You pasted a stray quote mark. Press **Ctrl+C** and type the command by hand. |
| Stats show `0 up` and `0 js/h` | Mac: run **Install Certificates** (step 2). Otherwise your network or a filter is blocking connections, so try a different network. |
| GitHub results are slow / `[gh] rate limited` | Add a `GITHUB_TOKEN`. |
| `[search] DuckDuckGo returned nothing` | DuckDuckGo is rate-limiting you. Add a `BRAVE_API_KEY`, or ignore it since the other sources keep working. |
| Stuck at the same numbers for a long time | Normal once it has found what's reachable. New proxy sites appear daily, and it re-sweeps every source on its own. Add API keys to reach more. |

**Be considerate:** the hunter only probes sites whose code looks like a proxy, waits out rate limits instead of getting around them, and limits itself to 2 requests per site at a time. Please keep it that way.

---

## Re-check the list

`tools/check_list.py` re-tests every server in `wispserverlist.txt` and rewrites `servers.json`, `alive.txt` and the status table above. The GitHub Action runs it every 6 hours, whenever `wispserverlist.txt` changes, and when you click **Actions → Check Wisp servers → Run workflow**.

To run it yourself, from the repo folder:
```
pip install aiohttp
python tools/check_list.py
```

**Adding servers:** add a line to `wispserverlist.txt` (just the `wss://…/` URL). The Action tests it automatically. The list is never changed by the bot. Servers that go down stay listed and show as 🔴, so remove them by hand once they've been down for a while.

---

## How a Wisp server is detected

Wisp runs over a WebSocket. Every packet is **1 byte of type + 4 bytes of stream ID (little-endian) + payload**.

| Type | Name | Meaning |
|---|---|---|
| `0x01` | CONNECT | Client opens a stream: stream type (`0x01` TCP, `0x02` UDP), port (2 bytes LE), hostname |
| `0x02` | DATA | Data for a stream |
| `0x03` | CONTINUE | Flow control. **A v1 server sends this first, on stream 0.** |
| `0x04` | CLOSE | Stream closed, with a reason byte (unreachable, blocked, throttled...) |
| `0x05` | INFO | **A v2 server sends this first**, with its version and extensions |

So a server is a working Wisp server if, right after you connect, it sends `03 00 00 00 00 …` (v1) or `05 00 00 00 00 …` (v2). The feature tests then open real streams: an HTTP request to `example.com` (TCP), a DNS query to `1.1.1.1:53` (UDP), and a request to an ad domain (DNS-clean).

---

## Host your own

The most reliable option, and the one that doesn't cost anyone else bandwidth:

- [wisp-server-node](https://github.com/MercuryWorkshop/wisp-server-node) (Node.js)
- [wisp-server-python](https://github.com/MercuryWorkshop/wisp-server-python) (Python)
- [epoxy-server](https://github.com/MercuryWorkshop/epoxy-tls) (Rust, fastest)

---

## Files in this repo

```
wispserverlist.txt              the full server list (edit this to add or remove servers)
alive.txt                       working servers only, fastest first (auto-generated)
servers.json                    full test results and uptime history (auto-generated)
tools/wisp_hunter.py            discovery pipeline
tools/check_list.py             re-tests wispserverlist.txt and updates the files above
tools/seeds.txt                 starting sites for the hunter
tools/feeds.txt                 pages the hunter re-reads every 30 minutes
.github/workflows/check-servers.yml   runs check_list.py every 6 hours
```
