package com.unfilter.app

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.unfilter.app.core.DnsMode
import com.unfilter.app.core.DnsResolver
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Manual diagnosis: where exactly does a site fail (DNS, TCP, TLS, HTTP)? Pass -e host <name>. */
@RunWith(AndroidJUnit4::class)
class DiagnoseTest {
    @Test fun diagnose() {
        val host = androidx.test.platform.app.InstrumentationRegistry.getArguments().getString("host") ?: "telegram.org"
        val ips = DnsResolver(DnsMode.CLOUDFLARE).resolve(host)
        Log.i(T, "$host DNS -> $ips")
        for (ip in ips.take(2)) {
            val t0 = System.currentTimeMillis()
            try {
                Socket().use { s ->
                    s.soTimeout = 8000
                    s.connect(InetSocketAddress(ip, 443), 8000)
                    Log.i(T, "$ip TCP ok in ${System.currentTimeMillis() - t0}ms")
                    val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(s, host, 443, true) as SSLSocket
                    ssl.startHandshake()
                    Log.i(T, "$ip TLS ok ${ssl.session.protocol}")
                    ssl.outputStream.write("HEAD / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
                    Log.i(T, "$ip HTTP: ${ssl.inputStream.bufferedReader().readLine()}")
                }
            } catch (e: Exception) {
                Log.i(T, "$ip failed after ${System.currentTimeMillis() - t0}ms: $e")
            }
        }
    }
    companion object { const val T = "UnfilterDiag" }
}
