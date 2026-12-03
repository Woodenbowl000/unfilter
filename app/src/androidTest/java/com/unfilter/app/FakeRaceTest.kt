package com.unfilter.app

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.unfilter.app.core.DnsMode
import com.unfilter.app.core.DnsResolver
import com.unfilter.app.core.SocketWire
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetSocketAddress
import java.net.Socket

/**
 * The fake trick rewrites the decoy's page right after it leaves the TCP queue. A TTL-64 decoy reaches
 * the server, so the server's answer shows which bytes really went out first: it must be the decoy
 * every time, at any size (no race between sending and rewriting).
 */
@RunWith(AndroidJUnit4::class)
class FakeRaceTest {
    private val dns = DnsResolver(DnsMode.CLOUDFLARE)

    private fun once(size: Int): String {
        val ip = dns.resolve("example.com").first()
        Socket().use { s ->
            s.tcpNoDelay = true
            s.soTimeout = 8000
            s.connect(InetSocketAddress(ip, 80), 5000)
            val pad = "X-Pad: " + "a".repeat(maxOf(0, size - 40)) + "\r\n"
            val real = ("GET / HTTP/1.1\r\n" + pad).toByteArray()
            val fake = ("XYZ / HTTP/1.1\r\n" + pad).toByteArray()
            val rest = "Host: example.com\r\nConnection: close\r\n\r\n".toByteArray()
            SocketWire(s).use { w ->
                w.sendFake(real, fake, 64, w.defaultTtl(), false)
                w.send(rest)
            }
            return s.getInputStream().bufferedReader().readLine() ?: "eof"
        }
    }

    @Test fun decoyAlwaysGoesOutFirst() {
        for (size in listOf(16, 600, 1400)) {
            val res = (1..10).map { runCatching { once(size) }.getOrElse { e -> e.javaClass.simpleName } }
            Log.i("UnfilterTest", "decoy ${size}B: ${res.groupingBy { it.take(24) }.eachCount()}")
            assertEquals("real bytes went out instead of the decoy ($size B): $res", 0, res.count { it.contains(" 200 ") })
        }
    }
}
