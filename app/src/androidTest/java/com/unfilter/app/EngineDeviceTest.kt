package com.unfilter.app

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.unfilter.app.core.Anchor
import com.unfilter.app.core.AutoMemory
import com.unfilter.app.core.Cut
import com.unfilter.app.core.DnsMode
import com.unfilter.app.core.Method
import com.unfilter.app.core.Pos
import com.unfilter.app.core.DnsResolver
import com.unfilter.app.core.Finder
import com.unfilter.app.core.Presets
import com.unfilter.app.core.ProxyServer
import com.unfilter.app.core.Strategy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Runs the real engine on the phone against real sites. These sites aren't blocked, so every method
 * must still give a working connection: proves the tricks (incl. the native fake-packet splice) never
 * corrupt what the server receives.
 */
@RunWith(AndroidJUnit4::class)
class EngineDeviceTest {
    private val dns = DnsResolver(DnsMode.CLOUDFLARE)
    private val sites = listOf(
        "www.google.com", "www.wikipedia.org", "www.cloudflare.com", "github.com",
        "www.youtube.com", "x.com", "discord.com", "www.instagram.com", "www.reddit.com",
    )

    @Test fun dohResolves() {
        val ips = dns.resolve("www.wikipedia.org")
        Log.i(TAG, "wikipedia -> $ips")
        assertTrue(ips.isNotEmpty())
    }

    @Test fun everyPresetKeepsConnectionsWorking() {
        val failures = ArrayList<String>()
        for (p in listOf(null) + Presets.all) {
            val proxy = ProxyServer(p?.strategy ?: Strategy(), dns).start()
            try {
                val res = sites.map { site ->
                    // Long routes drop the odd packet: like the S&P 2025 methodology, a site only counts as
                    // broken by a method if it fails three times in a row
                    site to (1..3).any { Finder.openSite(proxy.port, site) }
                }
                Log.i(TAG, "${p?.id ?: "none"}: $res")
                res.filter { !it.second }.forEach { failures += "${p?.id ?: "none"} -> ${it.first}" }
            } finally {
                proxy.close()
            }
        }
        Log.i(TAG, "failures: $failures")
        assertTrue("broken: $failures", failures.isEmpty())
    }

    @Test fun udpAssociateAnswersDnsOverDoh() {
        val proxy = ProxyServer(Strategy(), dns, auth = "u" to "p").start()
        try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", proxy.port))
                val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
                o.write(byteArrayOf(5, 1, 2)); assertEquals(5, i.read()); assertEquals(2, i.read())
                o.write(byteArrayOf(1, 1, 'u'.code.toByte(), 1, 'p'.code.toByte())); i.read(); assertEquals(0, i.read())
                o.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
                val r = ByteArray(10); i.readFully(r)
                assertEquals(0, r[1].toInt())
                val relayPort = ((r[8].toInt() and 0xff) shl 8) or (r[9].toInt() and 0xff)
                DatagramSocket().use { u ->
                    u.soTimeout = 8000
                    val q = DnsResolver.buildQuery("example.com", 1)
                    // to the tunnel's virtual DNS address, as apps would
                    val pkt = byteArrayOf(0, 0, 0, 1, 198.toByte(), 18, 0, 2, 0, 53) + q
                    u.send(DatagramPacket(pkt, pkt.size, InetAddress.getByName("127.0.0.1"), relayPort))
                    val buf = ByteArray(2048); val resp = DatagramPacket(buf, buf.size)
                    u.receive(resp)
                    val answer = buf.copyOfRange(10, resp.length)
                    val ips = DnsResolver.parseAddresses(answer)
                    Log.i(TAG, "example.com via UDP associate -> $ips")
                    assertEquals(q[0], answer[0]); assertEquals(q[1], answer[1])
                    assertTrue(ips.isNotEmpty())
                }
            }
        } finally {
            proxy.close()
        }
    }

    /** Sends "GET" with a decoy "XYZ" in front of it at [ttl]; returns the server's status line. */
    private fun fakeRequest(ttl: Int, md5: Boolean = false): String {
        val ip = dns.resolve("example.com").first()
        Socket().use { s ->
            s.tcpNoDelay = true
            s.soTimeout = 10_000
            s.connect(InetSocketAddress(ip, 80), 5000)
            val rest = "/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".toByteArray()
            com.unfilter.app.core.SocketWire(s).use { w ->
                w.sendFake("GET ".toByteArray(), "XYZ ".toByteArray(), ttl, w.defaultTtl(), md5)
                w.send(rest)
            }
            return s.getInputStream().bufferedReader().readLine() ?: ""
        }
    }

    @Test fun fakePacketReallyGoesOutAndIsReplaced() {
        val far = fakeRequest(64) // decoy reaches the server: it sees "XYZ /" and rejects it
        val near = fakeRequest(2) // decoy dies on the way: the retransmission carries the real "GET"
        Log.i(TAG, "fake ttl64 -> $far | fake ttl2 -> $near")
        assertTrue("decoy was not sent: $far", !far.contains(" 200 "))
        assertTrue("real data not delivered: $near", near.contains(" 200 "))
    }

    /** Distances to real servers are measurable without root, quickly, and give a sane decoy range. */
    @Test fun serverDistanceIsMeasured() {
        val found = sites.take(6).map { h ->
            val ip = dns.resolve(h).first()
            val t = System.currentTimeMillis()
            val d = com.unfilter.app.core.Hops.measure(ip, 443, 2500)
            Log.i(TAG, "hops $h $ip = $d in ${System.currentTimeMillis() - t} ms")
            d
        }
        assertTrue("could not measure most servers: $found", found.count { it != null && it in 3..32 } >= 4)
    }

    /** With the MD5 option the server drops the decoy even though its TTL would reach it. */
    @Test fun md5DecoyIsDroppedByTheServer() {
        val supported = com.unfilter.app.core.Native.md5Supported()
        Log.i(TAG, "md5 supported: $supported")
        if (!supported) return
        val r = fakeRequest(64, md5 = true)
        Log.i(TAG, "fake ttl64+md5 -> $r")
        assertTrue("server took the signed decoy: $r", r.contains(" 200 "))
    }

    @Test fun wrongPasswordRejected() {
        val proxy = ProxyServer(Strategy(), dns, auth = "u" to "p").start()
        try {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", proxy.port))
                val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
                o.write(byteArrayOf(5, 1, 0)) // no-auth only
                i.read()
                assertEquals(0xff, i.read())
            }
        } finally {
            proxy.close()
        }
    }

    @Test fun autoModeKeepsSitesWorking() {
        AutoMemory.clear()
        val proxy = ProxyServer(Presets.byId(Presets.DEFAULT_ID)!!.strategy, dns, fallbacks = Presets.autoFallbacks).start()
        try {
            val res = sites.map { it to Finder.openSite(proxy.port, it) }
            Log.i(TAG, "auto: $res, learned ${AutoMemory.dump()}")
            assertTrue("broken with auto: $res", res.all { it.second })
        } finally {
            proxy.close()
        }
    }

    /**
     * A decoy with TTL 64 reaches the real server, so it receives a hello for the wrong name: a broken
     * first method. Cloudflare usually refuses that with a TLS alert, which auto mode must catch, then
     * recover with another method and remember it. (Sometimes it instead answers with its default
     * certificate; that only surfaces inside the encrypted handshake, so it isn't counted here. Real filters
     * reset or block, and the measured decoy range keeps decoys away from servers.)
     */
    @Test fun autoModeRecoversFromABrokenMethod() {
        val broken = Strategy(listOf(Cut(Method.FAKE, Pos(1, Anchor.HOST_END))), fakeTtl = 64)
        val site = "www.cloudflare.com"
        var recovered = 0
        for (attempt in 1..12) {
            AutoMemory.clear()
            val logs = ArrayList<String>()
            val proxy = ProxyServer(broken, dns, fallbacks = Presets.autoFallbacks, log = { synchronized(logs) { logs += it } }).start()
            try {
                val ok = Finder.openSite(proxy.port, site)
                val auto = synchronized(logs) { logs.filter { it.startsWith("auto") } }
                Log.i(TAG, "auto attempt $attempt: $ok $auto")
                if (auto.any { "blocked with" in it }) {
                    assertTrue("auto saw the block but didn't recover: $auto", ok)
                    assertTrue("recovered but learned nothing", AutoMemory.get(site) != null)
                    recovered++
                }
            } finally {
                proxy.close()
            }
            if (recovered >= 2) break
        }
        assertTrue("the server never refused the broken method, recovery untested", recovered > 0)
    }

    companion object { const val TAG = "UnfilterTest" }
}
