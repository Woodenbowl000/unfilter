package com.unfilter.app

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.unfilter.app.core.DnsMode
import com.unfilter.app.core.DnsResolver
import com.unfilter.app.core.ProxyServer
import com.unfilter.app.core.Strategy
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.DataInputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.CRC32
import kotlin.concurrent.thread
import kotlin.random.Random

/**
 * The relay under load, against local servers (so the network isn't what's measured): data integrity
 * with many parallel transfers, the cost of idle connections, and throughput / CPU per GB.
 */
@RunWith(AndroidJUnit4::class)
class RelayBenchTest {
    private lateinit var echo: ServerSocket
    private lateinit var sink: ServerSocket
    private lateinit var proxy: ProxyServer

    @Before fun setUp() {
        val lo = InetAddress.getByName("127.0.0.1")
        echo = ServerSocket(0, 512, lo)
        thread(isDaemon = true) {
            while (!echo.isClosed) {
                val c = runCatching { echo.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    runCatching { c.use { val b = ByteArray(65536); val i = c.getInputStream(); val o = c.getOutputStream(); while (true) { val n = i.read(b); if (n < 0) break; o.write(b, 0, n) } } }
                }
            }
        }
        sink = ServerSocket(0, 16, lo) // swallows uploads, then answers with the byte count
        thread(isDaemon = true) {
            while (!sink.isClosed) {
                val c = runCatching { sink.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    runCatching { c.use { val b = ByteArray(262144); var t = 0L; val i = c.getInputStream(); while (true) { val n = i.read(b); if (n < 0) break; t += n }; c.getOutputStream().write(t.toString().toByteArray()) } }
                }
            }
        }
        proxy = ProxyServer(Strategy(), DnsResolver(DnsMode.PLAIN)).start()
    }

    @After fun tearDown() {
        proxy.close(); echo.close(); sink.close()
    }

    private fun open(port: Int): Socket {
        val s = Socket("127.0.0.1", proxy.port)
        s.soTimeout = 30_000
        val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
        o.write(byteArrayOf(5, 1, 0)); i.readFully(ByteArray(2))
        o.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, (port shr 8).toByte(), port.toByte())); i.readFully(ByteArray(10))
        return s
    }

    private fun tasks() = File("/proc/self/task").list()?.size ?: -1
    private fun ioThreads() = Thread.getAllStackTraces().keys.count { it.name == "unfilter-io" }

    @Test fun integrityUnderParallelLoad() {
        val conns = 32
        val size = 4 * 1024 * 1024
        val pool = Executors.newFixedThreadPool(conns * 2)
        val t0 = System.currentTimeMillis()
        val results = (0 until conns).map { k ->
            pool.submit<Boolean> {
                open(echo.localPort).use { s ->
                    val data = Random(k).nextBytes(size)
                    val sentCrc = CRC32().apply { update(data) }.value
                    val writer = pool.submit { var off = 0; while (off < size) { val n = minOf(size - off, 1 + Random(k + off).nextInt(40000)); s.getOutputStream().write(data, off, n); off += n } }
                    val back = ByteArray(size); DataInputStream(s.getInputStream()).readFully(back)
                    writer.get()
                    CRC32().apply { update(back) }.value == sentCrc
                }
            }
        }.map { it.get(120, TimeUnit.SECONDS) }
        pool.shutdown()
        val ms = System.currentTimeMillis() - t0
        Log.i(TAG, "integrity: ${results.count { it }}/$conns ok, ${conns * size * 2 / 1048576} MB through the relay in $ms ms")
        assertEquals(conns, results.count { it })
    }

    @Test fun idleConnectionsCost() {
        val n = 300
        val baseTasks = tasks(); val baseIo = ioThreads()
        val socks = (0 until n).map { k ->
            open(echo.localPort).also { s -> s.getOutputStream().write(k); assertEquals(k and 0xff, s.getInputStream().read()) }
        }
        Thread.sleep(12_000) // let finished handler threads time out
        val tasks = tasks() - baseTasks; val io = ioThreads() - baseIo
        Log.i(TAG, "idle: $n open connections -> +$tasks threads in the process (+$io Java relay threads, ${proxy.relayedConnections()} in the native relay; the test's echo server adds $n)")
        socks.forEach { it.close() }
        Thread.sleep(1500)
        Log.i(TAG, "idle: after closing, relay threads ${ioThreads() - baseIo}")
    }

    /** Mail/SSH-style: the server talks first. The relay must not wait for the app's first packet. */
    @Test fun serverSpeaksFirst() {
        val banner = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        thread(isDaemon = true) {
            runCatching {
                banner.accept().use { c ->
                    c.getOutputStream().write("220 ready\r\n".toByteArray())
                    val line = c.getInputStream().bufferedReader().readLine()
                    c.getOutputStream().write("221 got $line\r\n".toByteArray())
                }
            }
        }
        open(banner.localPort).use { s ->
            val r = s.getInputStream().bufferedReader()
            assertEquals("220 ready", r.readLine())
            s.getOutputStream().write("QUIT\r\n".toByteArray())
            assertEquals("221 got QUIT", r.readLine())
        }
        banner.close()
    }

    /**
     * A 1-byte first packet followed at once by more data must arrive byte for byte. (ByeDPIAndroid 1.2.0
     * lost a byte here in 1-3 of 20 tries on the test phone; see CompetitorBenchTest.)
     */
    @Test fun tinyFirstPacketArrivesIntact() {
        repeat(30) { k ->
            val total = 1 + 8 + 65536
            val sent = ByteArray(total) { (it * 31 + k).toByte() }
            val srv = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
            val got = java.io.ByteArrayOutputStream()
            val t = thread { runCatching { srv.accept().use { c -> c.soTimeout = 3000; val b = ByteArray(65536); val i = c.getInputStream(); while (got.size() < total) { val n = i.read(b); if (n < 0) break; got.write(b, 0, n) } } } }
            open(srv.localPort).use { s -> s.tcpNoDelay = true; val o = s.getOutputStream(); o.write(sent, 0, 1); o.write(sent, 1, 8); o.write(sent, 9, 65536); t.join(5000) }
            srv.close()
            assertTrue("try $k: got ${got.size()} of $total bytes", got.toByteArray().contentEquals(sent))
        }
    }

    /** The app closes its sending side and still gets the whole answer (HTTP/1.0-style uploads). */
    @Test fun halfCloseDeliversTheAnswer() {
        open(sink.localPort).use { s ->
            s.getOutputStream().write(ByteArray(100_000))
            s.shutdownOutput()
            assertEquals("100000", String(s.getInputStream().readBytes()))
        }
    }

    @Test fun throughputAndCpu() {
        val total = 256L * 1024 * 1024
        val buf = Random(1).nextBytes(1 shl 20)
        val cpu0 = android.os.Process.getElapsedCpuTime()
        val t0 = System.nanoTime()
        open(sink.localPort).use { s ->
            var left = total
            while (left > 0) { val n = minOf(left, buf.size.toLong()).toInt(); s.getOutputStream().write(buf, 0, n); left -= n }
            s.shutdownOutput()
            val got = String(s.getInputStream().readBytes()).toLong()
            assertEquals(total, got)
        }
        val sec = (System.nanoTime() - t0) / 1e9
        val cpu = android.os.Process.getElapsedCpuTime() - cpu0
        Log.i(TAG, "throughput: ${"%.0f".format(total / 1048576 / sec)} MB/s, process CPU ${cpu} ms for ${total / 1048576} MB (${cpu * 1024 / (total / 1048576)} ms/GB incl. test client+sink)")
        assertTrue(sec > 0)
    }

    /** Fair comparison: Java relay vs native relay, alternated in the same run, median of 4 each. */
    @Test fun javaVersusNative() {
        val total = 128L * 1024 * 1024
        val buf = Random(2).nextBytes(1 shl 20)
        val res = mapOf(false to ArrayList<Pair<Double, Long>>(), true to ArrayList())
        repeat(4) {
            for (native in listOf(false, true)) {
                val p = ProxyServer(Strategy(), DnsResolver(DnsMode.PLAIN), nativeRelay = native).start()
                try {
                    val cpu0 = android.os.Process.getElapsedCpuTime(); val t0 = System.nanoTime()
                    val s = Socket("127.0.0.1", p.port)
                    s.use {
                        val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
                        o.write(byteArrayOf(5, 1, 0)); i.readFully(ByteArray(2))
                        val port = sink.localPort
                        o.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, (port shr 8).toByte(), port.toByte())); i.readFully(ByteArray(10))
                        var left = total
                        while (left > 0) { val n = minOf(left, buf.size.toLong()).toInt(); o.write(buf, 0, n); left -= n }
                        s.shutdownOutput()
                        assertEquals(total, String(i.readBytes()).toLong())
                    }
                    val sec = (System.nanoTime() - t0) / 1e9
                    res[native]!! += (total / 1048576 / sec) to (android.os.Process.getElapsedCpuTime() - cpu0)
                } finally { p.close() }
            }
        }
        for ((native, r) in res) {
            val mbs = r.map { it.first }.sorted(); val cpu = r.map { it.second }.sorted()
            Log.i(TAG, "A/B ${if (native) "native" else "java  "}: median ${"%.0f".format((mbs[1] + mbs[2]) / 2)} MB/s (runs ${mbs.map { "%.0f".format(it) }}), CPU median ${(cpu[1] + cpu[2]) / 2} ms per 128 MB incl. test client+sink")
        }
    }

    companion object { const val TAG = "UnfilterBench" }
}
