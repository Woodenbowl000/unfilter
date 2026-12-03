package com.unfilter.app.core

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import kotlin.concurrent.thread

/** SOCKS5 UDP ASSOCIATE through the shared UDP hub, against a local UDP echo server. */
class UdpTest {
    private val lo = InetAddress.getByName("127.0.0.1")
    private lateinit var echo: DatagramSocket
    private lateinit var proxy: ProxyServer

    @Before fun setUp() {
        echo = DatagramSocket(0, lo)
        thread(isDaemon = true) {
            val b = ByteArray(65535)
            while (!echo.isClosed) {
                val p = DatagramPacket(b, b.size)
                runCatching { echo.receive(p); echo.send(DatagramPacket(b, p.length, p.socketAddress)) }
            }
        }
        proxy = ProxyServer(Strategy(), DnsResolver(DnsMode.PLAIN), blockQuic = true, nativeRelay = false, udpIdleMs = 300)
            .start()
    }

    @After fun tearDown() {
        proxy.close(); echo.close()
    }

    /** Opens an association; returns the control connection and the relay port. */
    private fun associate(): Pair<Socket, Int> {
        val s = Socket("127.0.0.1", proxy.port)
        s.soTimeout = 5000
        val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
        o.write(byteArrayOf(5, 1, 0)); i.readFully(ByteArray(2))
        o.write(byteArrayOf(5, 3, 0, 1, 0, 0, 0, 0, 0, 0))
        val r = ByteArray(10); i.readFully(r)
        assertEquals(0, r[1].toInt())
        return s to (((r[8].toInt() and 0xff) shl 8) or (r[9].toInt() and 0xff))
    }

    private fun header(port: Int) = byteArrayOf(0, 0, 0, 1, 127, 0, 0, 1, (port shr 8).toByte(), port.toByte())

    @Test fun manyAssociationsOnOneThread() {
        val n = 200
        val assocs = (0 until n).map { associate() }
        val client = DatagramSocket(0, lo).apply { soTimeout = 3000 }
        // send 3 datagrams through each association, then collect every echo
        val expected = HashSet<String>()
        for ((k, a) in assocs.withIndex()) repeat(3) { j ->
            val payload = "a$k-$j".toByteArray()
            expected += String(payload)
            val pkt = header(echo.localPort) + payload
            client.send(DatagramPacket(pkt, pkt.size, InetSocketAddress(lo, a.second)))
        }
        val got = HashSet<String>()
        val b = ByteArray(2048)
        try {
            while (got.size < expected.size) {
                val p = DatagramPacket(b, b.size); client.receive(p)
                assertTrue("reply must carry a SOCKS header for the echo server", p.length > 10 && b[3].toInt() == 1)
                assertEquals(echo.localPort, ((b[8].toInt() and 0xff) shl 8) or (b[9].toInt() and 0xff))
                got += String(b, 10, p.length - 10)
            }
        } catch (_: SocketTimeoutException) {
        }
        assertEquals(expected, got)
        val hub = Thread.getAllStackTraces().keys.count { it.name == "unfilter-udp" && it.isAlive }
        assertEquals("all associations share one thread", 1, hub)
        assertEquals(n, proxy.udpAssociations())
        assocs.forEach { it.first.close() }
        client.close()
    }

    @Test fun quicIsDroppedAndBigDatagramsSurvive() {
        val (ctl, relayPort) = associate()
        val client = DatagramSocket(0, lo).apply { soTimeout = 1500 }
        val big = ByteArray(60_000) { (it * 7).toByte() }
        val pkt = header(echo.localPort) + big
        client.send(DatagramPacket(pkt, pkt.size, InetSocketAddress(lo, relayPort)))
        val b = ByteArray(65535); val p = DatagramPacket(b, b.size); client.receive(p)
        assertArrayEquals(big, b.copyOfRange(10, p.length))
        // UDP to port 443 (QUIC) is dropped so browsers fall back to TCP, where the tricks work
        val quic = byteArrayOf(0, 0, 0, 1, 127, 0, 0, 1, 1, 0xbb.toByte(), 1, 2, 3)
        client.send(DatagramPacket(quic, quic.size, InetSocketAddress(lo, relayPort)))
        val dropped = runCatching { client.receive(DatagramPacket(b, b.size)) }.isFailure
        assertTrue(dropped)
        ctl.close(); client.close()
    }

    @Test fun idleAssociationIsClosed() {
        val (ctl, _) = associate()
        ctl.soTimeout = 15_000
        // the hub sweeps every 5 s; with a 300 ms idle limit the control connection must be closed by then
        val t = System.currentTimeMillis()
        assertEquals(-1, ctl.getInputStream().read())
        assertTrue(System.currentTimeMillis() - t < 12_000)
        assertEquals(0, proxy.udpAssociations())
    }
}
