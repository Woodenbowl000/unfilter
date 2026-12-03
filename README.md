# Unfilter

An Android app that gets past DPI (deep packet inspection) site blocking, in the spirit of ByeDPI,
with its own bypass engine and a one-button interface.

Filters usually read the site name from the first packet of each connection (the TLS ClientHello SNI,
or the HTTP `Host` header). Unfilter reshapes that packet on the phone so the filter can't read it,
while the real server still receives the exact bytes. There is no remote server: traffic goes straight
to the sites, the IP address doesn't change, and it is not a privacy VPN.

## How it works

```
apps ──► Android VpnService (TUN) ──► hev-socks5-tunnel (native, lwIP) ──► ProxyServer (Kotlin, 127.0.0.1)
                                                                              │ first packet reshaped
                                                                              ▼
                                                                         real network
```

* `vpn/UnfilterVpn.kt`: captures traffic and excludes our own app, so the proxy's sockets reach the real network.
  IPv6 is offered to apps only when the real network has it.
* `core/ProxyServer.kt`: local SOCKS5 (random user/password per session). TCP: the first packet goes through
  the planner. UDP: DNS (port 53) is answered over DNS-over-HTTPS, and QUIC (UDP 443) is dropped so browsers use TCP.
* `core/Desync.kt`: finds the SNI/Host and plans the pieces. The tricks are:
  * **split**: send the name in separate TCP segments.
  * **disorder**: one piece with TTL 1, which the kernel resends out of order.
  * **OOB**: an urgent byte the server discards.
  * **TLS record split**.
  * **fake**: a decoy with the name scrambled.
  * **HTTP Host disguise**.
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
* `core/Finder.kt`: "Find what works". It tries every preset on the test sites and picks the best. Sites that
  don't answer even when asked for a harmless name are reported as blocked by IP, which no trick can fix.

## Build

Requires JDK 17, Android SDK 35 and NDK 27.0.12077973.

```
git submodule update --init --recursive     # hev-socks5-tunnel + its submodules
gradle testDebugUnitTest assembleDebug      # JVM tests + APK
gradle connectedDebugAndroidTest            # on-device engine tests (needs internet)
```

`AutoTest` (JVM) runs auto mode against a stand-in filtered server: resets, silence and TLS alerts lead to a retry and
the working method is remembered. Sites that open the first time need one connection and nothing is learned.
`EngineDeviceTest.autoModeRecoversFromABrokenMethod` does the same on a real network. It starts with a decoy that
reaches the server (Cloudflare answers with a TLS alert), and auto mode recovers with a working method.

`EngineDeviceTest` checks on a real phone that every preset keeps real HTTPS connections working. It also proves the fake
packet really goes out and is replaced: a decoy `XYZ` with TTL 64 gets `405` from the server, and with TTL 2 the real `GET` gets `200`.

## Credits

[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (MIT) provides the TUN-to-SOCKS layer. The bypass
ideas come from [ByeDPI](https://github.com/hufrea/byedpi); the engine here is our own Kotlin/C implementation.
