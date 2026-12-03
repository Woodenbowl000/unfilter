package com.unfilter.app

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.unfilter.app.core.DnsMode
import com.unfilter.app.core.DnsResolver
import com.unfilter.app.core.ProxyServer
import com.unfilter.app.core.Strategy
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import java.io.DataInputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread
import kotlin.random.Random

/**
 * Head-to-head with another SOCKS5 proxy on the phone (ByeDPIAndroid in proxy mode, port from the
 * "otherPort" argument). Same client, same local servers. Run one method at a time with `am instrument`;
 * the other proxy's CPU is read from its /proc entry by the caller around the run.
 */
@RunWith(AndroidJUnit4::class)
class CompetitorBenchTest {
    private val lo = InetAddress.getByName("127.0.0.1")

    private fun sink(): ServerSocket = ServerSocket(0, 64, lo).also { ss ->
        thread(isDaemon = true) {
            while (!ss.isClosed) {
                val c = runCatching { ss.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    runCatching {
                        c.use {
                            val b = ByteArray(262144); var t = 0L; val i = c.getInputStream()
                            // 1-byte ping mode for latency runs, bulk mode otherwise
                            val first = i.read(); if (first < 0) return@use
                            if (first == 'p'.code) { c.getOutputStream().write('o'.code); return@use }
                            if (first == 'b'.code) { // length-prefixed bulk: no half-close needed
                                val want = DataInputStream(i).readLong()
                                while (t < want) { val n = i.read(b, 0, minOf(b.size.toLong(), want - t).toInt()); if (n < 0) break; t += n }
                                c.getOutputStream().write(t.toString().toByteArray()); c.getOutputStream().write(10)
                                return@use
                            }
                            t = 1 // half-close mode: read to EOF, then answer
                            while (true) { val n = i.read(b); if (n < 0) break; t += n }
                            c.getOutputStream().write(t.toString().toByteArray())
                        }
                    }
                }
            }
        }
    }

    private fun socks(proxyPort: Int, target: Int): Socket {
        val s = Socket("127.0.0.1", proxyPort)
        s.tcpNoDelay = true
        s.soTimeout = 60_000
        val o = s.getOutputStream(); val i = DataInputStream(s.getInputStream())
        o.write(byteArrayOf(5, 1, 0)); i.readFully(ByteArray(2))
        o.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, (target shr 8).toByte(), target.toByte())); i.readFully(ByteArray(10))
        return s
    }

    /** CPU ticks (1/100 s) of this process's threads whose name starts with [prefix]. */
    private fun ticks(prefix: String): Long = File("/proc/self/task").listFiles()?.sumOf { t ->
        runCatching {
            if (!File(t, "comm").readText().trim().startsWith(prefix)) 0L
            else File(t, "stat").readText().substringAfterLast(')').trim().split(' ').let { it[11].toLong() + it[12].toLong() }
        }.getOrDefault(0L)
    } ?: 0L

    private fun run(label: String, proxyPort: Int, ourTicks: (() -> Long)?) {
        val ss = sink()
        val total = 128L * 1024 * 1024
        val buf = Random(3).nextBytes(1 shl 20)
        try {
            // connection setup: 200 sequential connects + 1-byte round trip
            repeat(20) { socks(proxyPort, ss.localPort).use { s -> s.getOutputStream().write('p'.code); s.getInputStream().read() } } // warm-up
            val c0 = System.nanoTime()
            repeat(200) { socks(proxyPort, ss.localPort).use { s -> s.getOutputStream().write('p'.code); assertEquals('o'.code, s.getInputStream().read()) } }
            val connectMs = (System.nanoTime() - c0) / 1e6 / 200
            // bulk: 1 warm-up + 5 measured uploads of 128 MB
            val speeds = ArrayList<Double>()
            val t0 = ourTicks?.invoke()
            repeat(6) { k ->
                val st = System.nanoTime()
                socks(proxyPort, ss.localPort).use { s ->
                    val o = s.getOutputStream()
                    // header and the first megabyte in one write (a tiny first packet trips some proxies)
                    val head = java.nio.ByteBuffer.allocate(9).put('b'.code.toByte()).putLong(total).array()
                    o.write(head + buf)
                    var left = total - buf.size
                    while (left > 0) { val n = minOf(left, buf.size.toLong()).toInt(); o.write(buf, 0, n); left -= n }
                    assertEquals(total, s.getInputStream().bufferedReader().readLine().toLong())
                }
                if (k > 0) speeds += total / 1048576 / ((System.nanoTime() - st) / 1e9)
            }
            val cpu = ourTicks?.let { (it() - t0!!) * 10 } // ms
            // compatibility: the app half-closes (done sending) and still expects the answer
            val halfClose = runCatching {
                socks(proxyPort, ss.localPort).use { s ->
                    s.soTimeout = 5000
                    s.getOutputStream().write(ByteArray(1000)); s.shutdownOutput()
                    String(s.getInputStream().readBytes()) == "1000"
                }
            }.getOrDefault(false)
            val sorted = speeds.sorted()
            Log.i(TAG, "$label: half-close ${if (halfClose) "works" else "BROKEN"}, connect ${"%.2f".format(connectMs)} ms avg, bulk median ${"%.0f".format(sorted[2])} MB/s ${sorted.map { "%.0f".format(it) }}" +
                (cpu?.let { ", proxy CPU $it ms for ${5 * 128 + 128} MB" } ?: ""))
        } finally {
            ss.close()
        }
    }

    @Test fun unfilter() {
        val p = ProxyServer(Strategy(), DnsResolver(DnsMode.PLAIN)).start()
        try {
            run("UNFILTER", p.port) { ticks("unfilter-") }
        } finally {
            p.close()
        }
    }

    @Test fun other() {
        val port = InstrumentationRegistry.getArguments().getString("otherPort", "1080").toInt()
        run("OTHER", port, null)
    }

    /** Connection setup, interleaved one by one so both proxies see the same phone state. */
    @Test fun latencyAB() {
        val port = InstrumentationRegistry.getArguments().getString("otherPort", "1080").toInt()
        val ss = sink()
        val p = ProxyServer(Strategy(), DnsResolver(DnsMode.PLAIN)).start()
        // the same proxy treating the sink like a web port (no "who speaks first" check), as for real traffic
        val web = ProxyServer(Strategy(), DnsResolver(DnsMode.PLAIN), autoPorts = setOf(ss.localPort)).start()
        fun once(proxyPort: Int): Double {
            val t = System.nanoTime()
            socks(proxyPort, ss.localPort).use { s -> s.getOutputStream().write('p'.code); assertEquals('o'.code, s.getInputStream().read()) }
            return (System.nanoTime() - t) / 1e6
        }
        try {
            repeat(30) { once(p.port); once(web.port); once(port) } // warm-up
            val ours = ArrayList<Double>(); val oursWeb = ArrayList<Double>(); val theirs = ArrayList<Double>()
            repeat(300) { ours += once(p.port); oursWeb += once(web.port); theirs += once(port) }
            fun q(l: List<Double>, f: Double) = l.sorted()[((l.size - 1) * f).toInt()]
            Log.i(TAG, "latency A/B (ms) median/p90: UNFILTER any-port ${"%.2f".format(q(ours, 0.5))}/${"%.2f".format(q(ours, 0.9))}  UNFILTER web-port ${"%.2f".format(q(oursWeb, 0.5))}/${"%.2f".format(q(oursWeb, 0.9))}  OTHER ${"%.2f".format(q(theirs, 0.5))}/${"%.2f".format(q(theirs, 0.9))}")
        } finally {
            p.close(); web.close(); ss.close()
        }
    }

    companion object { const val TAG = "UnfilterVs" }
}
