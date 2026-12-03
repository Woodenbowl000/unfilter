package com.unfilter.app.core

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/**
 * Auto mode against a stand-in "filtered" server on localhost. The methods here are all plain sends
 * (different TTLs, no cuts), so this runs on the JVM and tests the retry logic itself, not the tricks.
 */
class AutoTest {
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

    private val serverHello = byteArrayOf(0x16, 3, 3, 0, 2, 'o'.code.toByte(), 'k'.code.toByte())
    private val methods = (2..6).map { Strategy(ttl = it) } // five distinct methods
    private val preferred = Strategy(ttl = 1)

    /** How the stand-in server treats connection number i (0-based). */
    private enum class Act { RESET, SILENT, ALERT, ANSWER }
    @Volatile private var plan: (Int) -> Act = { Act.ANSWER }
    private val conns = AtomicInteger()
    private lateinit var site: ServerSocket
    private lateinit var proxy: ProxyServer

    @Before fun setUp() {
        AutoMemory.clear()
        site = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        thread(isDaemon = true) {
            while (!site.isClosed) {
                val c = runCatching { site.accept() }.getOrNull() ?: break
                val i = conns.getAndIncrement()
                thread(isDaemon = true) { serve(c, plan(i)) }
            }
        }
        proxy = ProxyServer(
            strategy = preferred, fallbacks = methods, dns = DnsResolver(DnsMode.PLAIN),
            autoPorts = setOf(site.localPort), autoTimeoutMs = 400,
        ).start()
    }

    @After fun tearDown() {
        proxy.close()
        site.close()
    }

    private fun serve(c: Socket, act: Act) = c.use {
        val buf = ByteArray(4096)
        if (it.getInputStream().read(buf) <= 0) return
        when (act) {
            Act.RESET -> { it.setSoLinger(true, 0) } // close() now sends RST, like an injected reset
            Act.SILENT -> Thread.sleep(1500)
            Act.ALERT -> it.getOutputStream().write(byteArrayOf(0x15, 3, 3, 0, 2, 2, 40))
            Act.ANSWER -> {
                it.getOutputStream().write(serverHello)
                val n = it.getInputStream().read(buf) // then echo one message
                if (n > 0) it.getOutputStream().write(buf, 0, n)
            }
        }
    }

    /** Opens a connection through the proxy, sends a ClientHello and returns the first [want] bytes back. */
    private fun visit(host: String, want: Int = serverHello.size): ByteArray? = Socket("127.0.0.1", proxy.port).use { s ->
        s.soTimeout = 5000
        val o = s.getOutputStream()
        val i = DataInputStream(s.getInputStream())
        o.write(byteArrayOf(5, 1, 0))
        i.readFully(ByteArray(2))
        o.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1) + u16(site.localPort))
        i.readFully(ByteArray(10))
        o.write(clientHello(host))
        runCatching { ByteArray(want).also { i.readFully(it) } }.getOrNull()
    }

    @Test fun resetThenRetriesAndRemembers() {
        plan = { i -> if (i < 2) Act.RESET else Act.ANSWER }
        assertArrayEquals(serverHello, visit("blocked.test"))
        assertEquals(3, conns.get())
        assertEquals(methods[1], AutoMemory.get("blocked.test")) // preferred and methods[0] were reset
    }

    @Test fun silenceAndAlertCountAsBlocked() {
        plan = { i -> listOf(Act.SILENT, Act.ALERT).getOrElse(i) { Act.ANSWER } }
        assertArrayEquals(serverHello, visit("quiet.test"))
        assertEquals(methods[1], AutoMemory.get("quiet.test"))
    }

    @Test fun rememberedMethodGoesFirst() {
        plan = { i -> if (i < 3) Act.RESET else Act.ANSWER }
        assertArrayEquals(serverHello, visit("blocked.test"))
        val before = conns.get()
        assertArrayEquals(serverHello, visit("blocked.test"))
        assertEquals("second visit needs one connection", before + 1, conns.get())
    }

    @Test fun workingSiteUsesOneConnectionAndLearnsNothing() {
        assertArrayEquals(serverHello, visit("open.test"))
        assertEquals(1, conns.get())
        assertNull(AutoMemory.get("open.test"))
    }

    @Test fun dataFlowsAfterTheVerifiedAnswer() {
        plan = { i -> if (i < 1) Act.RESET else Act.ANSWER }
        Socket("127.0.0.1", proxy.port).use { s ->
            s.soTimeout = 5000
            val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
            o.write(byteArrayOf(5, 1, 0)); i.readFully(ByteArray(2))
            o.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1) + u16(site.localPort)); i.readFully(ByteArray(10))
            o.write(clientHello("echo.test"))
            assertArrayEquals(serverHello, ByteArray(serverHello.size).also { i.readFully(it) })
            o.write("ping".toByteArray())
            assertArrayEquals("ping".toByteArray(), ByteArray(4).also { i.readFully(it) })
        }
    }

    @Test fun everythingBlockedEndsLikeWithoutUnfilter() {
        plan = { Act.RESET }
        assertNull(visit("dead.test"))
        assertEquals(5, conns.get()) // MAX_TRIES attempts, then gives up
        assertNull(AutoMemory.get("dead.test"))
    }

    @Test fun autoOffMeansOneAttempt() {
        proxy.fallbacks = emptyList()
        plan = { Act.RESET }
        assertNull(visit("blocked.test"))
        assertEquals(1, conns.get())
    }

    // ----- judging answers

    @Test fun httpRedirectToOtherDomainIsABlockPage() {
        val get = "GET / HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n".toByteArray()
        val check = AutoCheck.of(get)!!
        fun ans(s: String) = s.toByteArray().let { check.problem(it, it.size) }
        assertNotNull(ans("HTTP/1.1 302 Found\r\nLocation: http://blocked.isp.example/warn\r\n\r\n"))
        assertNull(ans("HTTP/1.1 301 Moved\r\nLocation: https://www.youtube.com/\r\n\r\n"))
        assertNull(ans("HTTP/1.1 301 Moved\r\nLocation: https://m.youtube.com/\r\n\r\n"))
        assertNull(ans("HTTP/1.1 302 Found\r\nLocation: /watch\r\n\r\n"))
        assertNull(ans("HTTP/1.1 200 OK\r\n\r\n"))
    }

    @Test fun onlyReplayableFirstPacketsAreRetried() {
        assertNull(AutoCheck.of("POST /pay HTTP/1.1\r\nHost: a.b\r\n\r\n".toByteArray()))
        assertNull(AutoCheck.of(byteArrayOf(1, 2, 3)))
        assertNotNull(AutoCheck.of(clientHello("x.test")))
    }

    @Test fun memorySurvivesDumpAndLoad() {
        val s = Presets.byId("fake")!!.strategy
        AutoMemory.remember("a.test", s)
        val lines = AutoMemory.dump()
        AutoMemory.clear()
        AutoMemory.load(lines)
        assertEquals(s, AutoMemory.get("a.test"))
        assertEquals(listOf(s, preferred) + methods.take(3), AutoMemory.order("a.test", preferred, methods, 5))
    }
}
