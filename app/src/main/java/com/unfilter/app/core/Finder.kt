package com.unfilter.app.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * "Find what works": opens each test site through a private copy of the proxy, once with no tricks
 * (to see what's blocked) and once per preset, and ranks the presets by how many sites open.
 * A site counts as open when the TLS handshake succeeds with a valid certificate for that name and
 * the server answers an HTTP request.
 *
 * Sites whose server can't even be reached (TCP connect fails) are blocked by IP address: no packet
 * trick can help, so they're reported separately and not retried for every preset.
 */
class Finder(private val dns: DnsResolver) {

    enum class Reach { OPEN, UNREACHABLE, FAILED }

    class Row(val preset: Preset?, val results: List<Boolean>) {
        val score get() = results.count { it }
        val label get() = preset?.name ?: "Without Unfilter"
    }

    class Outcome(val sites: List<String>, val baseline: Row, val rows: List<Row>, val unreachable: List<String>) {
        /** Best preset; ties go to the gentler (earlier) one. Null if nothing beats doing nothing. */
        val best: Row? get() = rows.maxByOrNull { it.score }?.takeIf { it.score > baseline.score }
            ?.let { top -> rows.first { it.score == top.score } }
        /** Sites that can be reached at all */
        val reachable get() = sites.size - unreachable.size
        val nothingBlocked get() = baseline.score == reachable
        /** Reachable sites that still fail with the best method (or without, if nothing helped). */
        val stillFailing: List<String> get() {
            val r = (best ?: baseline).results
            return sites.filterIndexed { i, s -> !r[i] && s !in unreachable }
        }
    }

    suspend fun run(
        sites: List<String>,
        presets: List<Preset> = Presets.all,
        onRow: (Row, done: Int, total: Int) -> Unit,
    ): Outcome {
        val total = presets.size + 1
        val base = probeAll(null, sites)
        val baseline = Row(null, base.map { it == Reach.OPEN })
        onRow(baseline, 1, total)
        // A site that fails even when we hide its name is blocked by IP, not by name
        val unreachable = coroutineScope {
            sites.mapIndexed { i, s ->
                async(Dispatchers.IO) {
                    s.takeIf { base[i] == Reach.UNREACHABLE || (base[i] == Reach.FAILED && !answersUnderOtherName(s)) }
                }
            }.awaitAll().filterNotNull()
        }
        val testable = sites.filter { it !in unreachable }

        var done = 1
        val rows = ArrayList<Row>()
        for (chunk in presets.chunked(PARALLEL_PRESETS)) {
            val chunkRows = coroutineScope {
                chunk.map { p ->
                    async {
                        val ok = if (testable.isEmpty()) emptyList() else probeAll(p, testable).map { it == Reach.OPEN }
                        var j = 0
                        Row(p, sites.map { if (it in unreachable) false else ok[j++] })
                    }
                }.awaitAll()
            }
            chunkRows.forEach { onRow(it, ++done, total) }
            rows += chunkRows
        }
        return Outcome(sites, baseline, rows, unreachable)
    }

    /**
     * Connects straight to the site's server but asks for an unrelated, harmless name. If the server
     * answers (even with a certificate error), it's reachable and the block is name-based: our tricks
     * apply. If it stays silent or the connection dies, the address itself is blocked.
     */
    private fun answersUnderOtherName(host: String): Boolean {
        val ip = dns.resolve(host).firstOrNull() ?: return false
        return try {
            Socket().use { s ->
                s.soTimeout = 6000
                s.connect(InetSocketAddress(ip, 443), 5000)
                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(s, DECOY_NAME, 443, true) as SSLSocket
                ssl.sslParameters = ssl.sslParameters.apply { serverNames = listOf(SNIHostName(DECOY_NAME)) }
                ssl.startHandshake()
                true
            }
        } catch (e: Exception) {
            // A certificate complaint means the server did answer
            generateSequence<Throwable>(e) { it.cause }.any { it is java.security.cert.CertificateException }
        }
    }

    private suspend fun probeAll(preset: Preset?, sites: List<String>): List<Reach> = withContext(Dispatchers.IO) {
        val proxy = ProxyServer(preset?.strategy ?: Strategy(), dns).start()
        try {
            coroutineScope { sites.map { site -> async { probe(proxy.port, site) } }.awaitAll() }
        } finally {
            proxy.close()
        }
    }

    companion object {
        private const val PARALLEL_PRESETS = 3
        private const val DECOY_NAME = "www.example.com"

        fun openSite(proxyPort: Int, host: String, timeoutMs: Int = 7000) = probe(proxyPort, host, timeoutMs) == Reach.OPEN

        fun probe(proxyPort: Int, host: String, timeoutMs: Int = 7000): Reach = try {
            Socket().use { s ->
                s.soTimeout = timeoutMs
                s.connect(InetSocketAddress("127.0.0.1", proxyPort), 3000)
                val o = s.getOutputStream()
                val i = DataInputStream(s.getInputStream())
                o.write(byteArrayOf(5, 1, 0))
                if (i.read() != 5 || i.read() != 0) return Reach.FAILED
                val hb = host.toByteArray()
                o.write(byteArrayOf(5, 1, 0, 3, hb.size.toByte()) + hb + byteArrayOf(1, 0xbb.toByte()))
                val r = ByteArray(10)
                try {
                    i.readFully(r)
                } catch (_: SocketTimeoutException) {
                    return Reach.UNREACHABLE // the proxy is still trying to open TCP to the server
                }
                if (r[1] != 0.toByte()) return Reach.UNREACHABLE

                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(s, host, 443, true) as SSLSocket
                ssl.sslParameters = ssl.sslParameters.apply { serverNames = listOf(SNIHostName(host)) }
                ssl.startHandshake()
                if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, ssl.session)) return Reach.FAILED
                ssl.outputStream.write(
                    "HEAD / HTTP/1.1\r\nHost: $host\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".toByteArray()
                )
                val line = ssl.inputStream.bufferedReader().readLine()
                if (line != null && line.startsWith("HTTP/")) Reach.OPEN else Reach.FAILED
            }
        } catch (_: Exception) {
            Reach.FAILED
        }
    }
}
