package com.unfilter.app.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class SiteRulesTest {
    private fun rules(vararg r: Pair<String, String>) =
        SiteRules(r.map { SiteRule(it.first, it.second) }) { SiteRules.resolveBasic(it) }

    @Test fun matchesSiteAndSubdomainsMostSpecificFirst() {
        val r = rules("youtube.com" to "fake", "music.youtube.com" to SiteRule.DIRECT)
        assertEquals(Presets.byId("fake")!!.strategy, r.match("youtube.com"))
        assertEquals(Presets.byId("fake")!!.strategy, r.match("www.youtube.com"))
        assertEquals(Presets.byId("fake")!!.strategy, r.match("WWW.YouTube.com."))
        assertEquals(Strategy(), r.match("music.youtube.com"))
        assertEquals(Strategy(), r.match("a.music.youtube.com"))
        assertNull(r.match("notyoutube.com")) // only real subdomains, not lookalikes
        assertNull(r.match("youtube.co"))
        assertNull(r.match(null))
    }

    @Test fun normalizesWhatPeopleType() {
        assertEquals("example.com", SiteRules.normalize(" https://Example.com/path?x=1 "))
        assertEquals("example.com", SiteRules.normalize("*.example.com"))
        assertEquals("example.com", SiteRules.normalize("example.com:443"))
    }

    @Test fun storageRoundTripAndLearnedValues() {
        val list = listOf(SiteRule("a.com", "fake"), SiteRule("b.com", SiteRule.DIRECT))
        assertEquals(list, SiteRules.parse(SiteRules.format(list)))
        assertEquals("fake", SiteRules.valueFor(Presets.byId("fake")!!.strategy))
        assertEquals(SiteRule.DIRECT, SiteRules.valueFor(Strategy()))
        val odd = Strategy(listOf(Cut(Method.SPLIT, Pos(3, Anchor.HOST))), fakeTtl = 7)
        val v = SiteRules.valueFor(odd)
        assertTrue(v.startsWith("s:"))
        assertEquals(odd, SiteRules.resolveBasic(v))
        assertTrue(SiteRules.parse(listOf("garbage", "\tfake", "c.com\t")).isEmpty())
    }

    // ------------------------------------------------------------------ through the proxy

    private fun u16(n: Int) = byteArrayOf((n shr 8).toByte(), n.toByte())
    private fun clientHello(host: String): ByteArray {
        val name = host.toByteArray()
        val sni = u16(0) + u16(name.size + 5) + u16(name.size + 3) + byteArrayOf(0) + u16(name.size) + name
        val body = ByteArrayOutputStream().apply {
            write(byteArrayOf(3, 3)); write(ByteArray(32)); write(0)
            write(u16(2)); write(byteArrayOf(0x13, 1)); write(byteArrayOf(1, 0))
            write(u16(sni.size)); write(sni)
        }.toByteArray()
        val hs = byteArrayOf(1, 0, (body.size shr 8).toByte(), body.size.toByte()) + body
        return byteArrayOf(0x16, 3, 1) + u16(hs.size) + hs
    }

    /** A server that records what arrives first, and resets the first [resets] connections. */
    private class Site(val resets: Int) : AutoCloseable {
        val ss = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val conns = AtomicInteger()
        val received = CopyOnWriteArrayList<ByteArray>()
        init {
            thread(isDaemon = true) {
                while (!ss.isClosed) {
                    val c = runCatching { ss.accept() }.getOrNull() ?: break
                    val i = conns.getAndIncrement()
                    thread(isDaemon = true) {
                        c.use {
                            it.soTimeout = 2000
                            val b = ByteArray(4096)
                            val got = ByteArrayOutputStream()
                            runCatching { while (true) { val n = it.getInputStream().read(b); if (n <= 0) break; got.write(b, 0, n); if (it.getInputStream().available() == 0) Thread.sleep(50); if (it.getInputStream().available() == 0) break } }
                            received += got.toByteArray()
                            if (i < resets) it.setSoLinger(true, 0)
                            else it.getOutputStream().write(byteArrayOf(0x16, 3, 3, 0, 2, 'o'.code.toByte(), 'k'.code.toByte()))
                        }
                    }
                }
            }
        }
        override fun close() = ss.close()
    }

    private fun visit(proxyPort: Int, sitePort: Int, host: String): ByteArray? = Socket("127.0.0.1", proxyPort).use { s ->
        s.soTimeout = 5000
        val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
        o.write(byteArrayOf(5, 1, 0)); i.readFully(ByteArray(2))
        o.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1) + u16(sitePort)); i.readFully(ByteArray(10))
        o.write(clientHello(host))
        runCatching { ByteArray(7).also { i.readFully(it) } }.getOrNull()
    }

    @Test fun pinnedSiteSkipsAutoMode() {
        AutoMemory.clear()
        Site(resets = 2).use { site ->
            val p = ProxyServer(
                Strategy(ttl = 1), DnsResolver(DnsMode.PLAIN), fallbacks = (2..6).map { Strategy(ttl = it) },
                rules = rules("blocked.test" to SiteRule.DIRECT), autoPorts = setOf(site.ss.localPort), autoTimeoutMs = 400,
            ).start()
            try {
                assertNull("pinned: no retries, so the reset reaches the app", visit(p.port, site.ss.localPort, "www.blocked.test"))
                assertEquals(1, site.conns.get())
                assertNull(AutoMemory.get("www.blocked.test"))
            } finally { p.close() }
        }
    }

    @Test fun directRuleSendsTheHelloUntouchedOthersGetTheTrick() {
        Site(resets = 0).use { site ->
            val p = ProxyServer(
                Strategy(tlsRecs = listOf(Pos(1, Anchor.HOST))), DnsResolver(DnsMode.PLAIN),
                rules = rules("bank.test" to SiteRule.DIRECT), autoPorts = setOf(site.ss.localPort),
            ).start()
            try {
                assertTrue(visit(p.port, site.ss.localPort, "online.bank.test") != null)
                assertTrue(visit(p.port, site.ss.localPort, "other.test") != null)
                Thread.sleep(300)
                val byLen = site.received.sortedBy { it.size }
                assertArrayEquals("bank: exactly what the browser sent", clientHello("online.bank.test"), byLen.first { it.size == clientHello("online.bank.test").size })
                assertTrue("other site: record split adds a 5-byte header", site.received.any { it.size == clientHello("other.test").size + 5 })
            } finally { p.close() }
        }
    }

    @Test fun rulesChangeLive() {
        AutoMemory.clear()
        Site(resets = 1).use { site ->
            val p = ProxyServer(
                Strategy(ttl = 1), DnsResolver(DnsMode.PLAIN), fallbacks = listOf(Strategy(ttl = 2)),
                rules = rules("x.test" to SiteRule.DIRECT), autoPorts = setOf(site.ss.localPort), autoTimeoutMs = 400,
            ).start()
            try {
                assertNull(visit(p.port, site.ss.localPort, "x.test")) // pinned: reset passes through
                p.rules = SiteRules.NONE // rule removed while running
                assertTrue(visit(p.port, site.ss.localPort, "x.test") != null)
            } finally { p.close() }
        }
    }
}
