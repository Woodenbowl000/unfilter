# Unfilter

[![Latest release](https://img.shields.io/github/v/release/Woodenbowl000/unfilter?color=1263ba)](https://github.com/Woodenbowl000/unfilter/releases/latest)
[![Release downloads](https://img.shields.io/github/downloads/Woodenbowl000/unfilter/total?label=downloads)](https://github.com/Woodenbowl000/unfilter/releases)
[![Android 7.0 and up](https://img.shields.io/badge/Android-7.0%2B-20825d)](#try-it-on-android-70-or-later)
[![MIT license](https://img.shields.io/badge/license-MIT-20825d)](LICENSE)

Unfilter is an open-source Android app that helps you open sites blocked by deep packet inspection (DPI).
It runs on your phone and connects directly to websites. **Websites can still see your public IP address.**

[![Download Unfilter 0.5.0 for Android](docs/download.svg)](https://github.com/Woodenbowl000/unfilter/releases/download/v0.5.0/Unfilter-0.5.0.apk)

[Contribute](CONTRIBUTING.md) · [Release notes and SHA-256](https://github.com/Woodenbowl000/unfilter/releases/tag/v0.5.0) · [Report a bug](https://github.com/Woodenbowl000/unfilter/issues/new)

## Try it on Android 7.0 or later

1. Download and open the APK on your phone. If Android asks, allow your browser or file manager to install it.
2. Open Unfilter, tap the power button, and approve Android’s VPN request. Unfilter uses this permission to process traffic locally.
3. Try opening a site you had trouble reaching. Auto mode tries other methods when a connection fails and remembers what worked.

To choose a method for one site and its subdomains, open **Settings → Site rules**.

## Help improve Unfilter

**Testing on a phone?** [Open an issue](https://github.com/Woodenbowl000/unfilter/issues/new) with your device model, Android version, Unfilter version, and whether you used Wi-Fi or mobile data. Describe what you expected and what happened. Leave out browsing history, credentials, and private URLs.

**Contributing code?** [Build the app](#build) and run the JVM tests. A small pull request with a failing test that reproduces a bug is welcome, even if you’re still working on the fix.

## How it works

Filters usually read the site name from the first packet of each connection (the TLS ClientHello SNI,
or the HTTP `Host` header). Unfilter reshapes that packet on the phone so the filter can't read it,
while the real server still receives the exact bytes.

![Android apps connect through a local VPN service and proxy directly to the website.](docs/traffic.svg)

* `vpn/UnfilterVpn.kt`: captures traffic and excludes our own app, so the proxy's sockets reach the real network.
  IPv6 is offered to apps only when the real network has it.
* `core/ProxyServer.kt`: local SOCKS5 (random user/password per session). TCP: the first packet goes through
  the planner. After that, the connection is handed to the native relay. UDP: DNS (port 53) is answered over
  DNS-over-HTTPS, and QUIC (UDP 443) is dropped so browsers use TCP. HTTPS DNS records pass through, so browsers can
  still use Encrypted Client Hello.
* `jni/unfilter/relay.c`: after the first packet, both sockets go to one epoll thread that moves the bytes with
  `splice()`, socket to pipe to socket inside the kernel, never copied into the app. A direction reads only when
  its pipe is empty, so backpressure is natural. Half-close is passed on with `shutdown()`. Connections where the
  server talks first (mail, SSH) are detected with `poll()` and handed over straight away.
* **UdpHub**: every UDP association shares one NIO selector thread. Encrypted DNS lookups run as short pool tasks.
  Idle associations close after 60 s.
* `core/Desync.kt`: finds the SNI/Host and plans the pieces. The tricks are:
  * **split / multisplit**: send the name in two or three separate TCP segments.
  * **disorder**: one piece with TTL 1, which the kernel resends out of order.
  * **OOB**: an urgent byte the server discards.
  * **TLS record fragmentation**: the hello rebuilt as two or more TLS records, optionally lined up with TCP
    segments. The handshake bytes are unchanged, so it is fully standard.
  * **TLS 1.3 record label**: the record-layer version set to `0x0304`. This field is not part of the handshake.
  * **fake**: a realistic decoy (see below).
  * **HTTP Host disguise**.
* **Realistic decoys**: the decoy is the real hello with only the site name swapped for a real, harmless domain of
  the same length (for example `www.google.com` or `x.microsoft.com`). Every length field stays valid, the browser
  fingerprint is identical, and the client random and session id are refreshed. Names shorter than 6 characters
  fall back to scrambling. On kernels with `CONFIG_TCP_MD5SIG`, a "server-dropped" decoy carries a TCP MD5 option
  that servers discard, so no TTL tuning is needed. The app checks this at start and hides the option otherwise.
  The test phone (Android 16, kernel 6.12) does not have it.
* **Measured decoy range** (`core/Hops.kt`): a decoy must pass the filter but die before the site. Instead of a
  fixed TTL, Unfilter measures each server's distance without root. It opens one TCP connection per TTL from 1 to
  32 at once, and the smallest TTL that gets an answer is the hop count. It then uses `hops - 2`, capped at 12.
  The filter sits near the user, while decoys arriving near the server meet route changes and stateful load
  balancers. Servers within 3 hops (caches inside the ISP) get a plain split instead of a decoy. Measured on the
  test phone: Google/Cloudflare/X/YouTube 10 hops, Wikipedia 11, Reddit 12, Instagram 13, GitHub 28 (≈120 ms,
  cached 30 min).
  On GitHub, a decoy one hop short of the server failed 3 times in 8, because the route length varies (27–29).
  That is why the margin is two hops. ByeDPI needs the TTL set by hand, and zapret's autottl needs root to read
  packet TTLs.
* `jni/unfilter/fake.c`: the fake-packet trick. The decoy is spliced zero-copy (`vmsplice` + `splice`) with a
  low TTL, then the same page is overwritten with the real bytes, so the kernel's retransmission carries the real
  data. This is the same method as ByeDPI's Linux `fake`.
* `core/Auto.kt`: **auto mode** (on by default). On ports 80/443 the proxy holds back the server's first answer
  until it has checked it. A reset, silence (4 s), a TLS alert or an HTTP redirect to another domain (a block page)
  counts as blocked. The proxy then reconnects and replays the first packet with the next method, up to 5 attempts:
  what worked last time for this site, then the chosen method, then fallbacks. The app never sees the failed
  attempts. Only replayable first packets (TLS ClientHello, HTTP GET/HEAD) are retried. What works per site is
  remembered and saved across restarts.
* **Proxy mode**: instead of the VPN, Unfilter can run only the SOCKS5 proxy on `127.0.0.1:1080` (port configurable,
  no password). It can be used by AdGuard, Telegram or a browser, and leaves Android's VPN slot free.
* **Site rules** (`core/SiteRules.kt`, Settings → Site rules): pin a method to a site and its subdomains, or "No
  tricks". The most specific rule wins. Pinned sites skip auto mode. The same screen lists what auto mode has learned,
  each with a Pin or Forget button.
* `core/Finder.kt`: "Find what works". It tries every preset on the test sites and picks the best. Sites that
  don't answer even when asked for a harmless name are reported as blocked by IP, which no trick can fix.

## Efficiency

Measured on the test phone (`RelayBenchTest`, local servers so the network isn't what's measured):

| | Kotlin relay (0.3) | native relay (0.4) |
|---|---|---|
| throughput, A/B in the same run, median of 4 | 312 MB/s | **739 MB/s** |
| CPU per 128 MB (incl. the test's own client+server) | 673 ms | **324 ms** |
| threads for 300 idle connections | 600 | **0** (plus the one relay thread) |
| app threads after browsing 6 sites (63 TCP, 127 UDP sessions) | 135 | **53** (1 relay, 1 UDP, ~7 short-lived) |

Integrity: 32 parallel 4 MB echo transfers, checked with CRC32, all intact. Server-first protocols and half-close
are covered by their own tests.

## Head-to-head with ByeDPIAndroid 1.2.0

Run on the test phone (`CompetitorBenchTest`) against ByeDPIAndroid in proxy mode, with its default settings (its
desync applies only to HTTP/HTTPS, so the test traffic measures the plain relay). Same client, same local servers,
alternating runs.

| | Unfilter 0.5 | ByeDPIAndroid 1.2.0 |
|---|---|---|
| bulk throughput (median, 3 rounds) | **1152–1200 MB/s** | 695–711 MB/s |
| proxy CPU for the same work | **330–350 ms** | 1090–1230 ms |
| half-close (app finishes sending, still gets the answer) | **works** | broken: the reply never arrives |
| 1-byte first packet followed at once by more data, 20 tries | **20/20 intact** | 1–3 lost a byte |
| connection setup, interleaved, median | 5.3 ms | **4.7 ms** |

ByeDPI sets up a new connection about 0.5 ms faster in this loopback test. Unfilter's tricks run in Kotlin before the
handoff. On real connections, which take 30–300 ms, that is under 2%.

## Research behind the methods

* Niere, Lange, Merget, Somorovsky, *Transport Layer Obscurity: Circumventing SNI Censorship on the TLS-Layer*,
  IEEE S&P 2025 ([PDF](https://censorbib.nymity.ch/pdf/Niere2025a.pdf)). Table 4 reports TLS record fragmentation
  beating all three middleboxes of China's GFW and Iran's censor, accepted by 92.8% of the Tranco top 10k. Setting
  the record-header version to TLS 1.3 beats two of the three GFW middleboxes and Iran, and is accepted by 99.1%.
  Both work without touching the handshake transcript, which is what a proxy like Unfilter needs. That gives the
  `tlsrec-multi`, `tls13` and `tlsrec-tcp` presets, and their high place in auto mode's fallbacks.
* [Record fragmentation write-up](https://upb-syssec.github.io/blog/2023/record-fragmentation/) (Paderborn
  University): fragmentation alone, or combined with TCP segmentation, bypassed the GFW.
* Bock et al., *Geneva* (CCS 2019) ([PDF](https://par.nsf.gov/servlets/purl/10124772)): TCP segmentation is the
  client-side, no-root strategy that generalised across censors.
* [zapret](https://github.com/bol-van/zapret) (multisplit, hostfakesplit) and ByeDPI: the split and decoy designs.
* Amnesty International, *Shadows of Control* (2025) ([PDF](https://www.amnesty.org/en/wp-content/uploads/2025/09/ASA3302062025ENGLISH.pdf)):
  Pakistan's DPI is linked to Geedge Networks. That is a reason to expect GFW-style parsing, against which record
  fragmentation is the strongest measured technique.

## Build

Requires JDK 17, Android SDK 35 and NDK 27.0.12077973.

```
git submodule update --init --recursive     # hev-socks5-tunnel + its submodules
gradle testDebugUnitTest assembleDebug      # JVM tests + APK
gradle connectedDebugAndroidTest            # on-device engine tests (needs internet)
```

`PlannerTest` checks that every preset, with the name anywhere in the hello, leaves the handshake bytes exactly
as the browser wrote them, and only re-frames them. `FakeRaceTest` sends TTL-64 decoys of 16, 600 and 1400 bytes
and checks that the server always receives the decoy first, so there is no race between sending and rewriting.

`SiteRulesTest` (JVM) covers matching (subdomains, most-specific rule, no lookalike domains) and checks through the
proxy that a pinned site skips auto mode, that "No tricks" forwards the browser's bytes unchanged while other sites
get the trick, and that rule changes apply live. `RelayBenchTest.tinyFirstPacketArrivesIntact` guards the
byte-loss case above.

`UdpTest` (JVM) runs 200 UDP associations on the one hub thread, checks that 60 KB datagrams survive, that QUIC
is dropped, and that idle associations are closed. `RelayBenchTest` (device) measures the relay as in the table above.

`AutoTest` (JVM) runs auto mode against a stand-in filtered server: resets, silence and TLS alerts lead to a retry and
the working method is remembered. Sites that open the first time need one connection and nothing is learned.
`EngineDeviceTest.autoModeRecoversFromABrokenMethod` does the same on a real network. It starts with a decoy that
reaches the server (Cloudflare answers with a TLS alert), and auto mode recovers with a working method.

`EngineDeviceTest` checks on a real phone that every preset keeps real HTTPS connections working. It also proves the fake
packet really goes out and is replaced: a decoy `XYZ` with TTL 64 gets `405` from the server, and with TTL 2 the real `GET` gets `200`.

## Credits

[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT) provides the TUN-to-SOCKS layer. The bypass
ideas come from [ByeDPI](https://github.com/hufrea/byedpi); the engine here is our own Kotlin/C implementation.
