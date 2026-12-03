package com.unfilter.app.core

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random

/** Where DNS questions go. Many ISPs block sites at the DNS level too, which packet tricks can't fix. */
enum class DnsMode(val label: String, val blurb: String, val dohUrl: String?, val plain: String) {
    CLOUDFLARE("Cloudflare", "Fast, private (encrypted)", "https://1.1.1.1/dns-query", "1.1.1.1"),
    GOOGLE("Google", "Reliable (encrypted)", "https://dns.google/dns-query", "8.8.8.8"),
    QUAD9("Quad9", "Blocks known malware sites (encrypted)", "https://dns.quad9.net/dns-query", "9.9.9.9"),
    ADGUARD("AdGuard", "Blocks most ads and trackers (encrypted)", "https://dns.adguard-dns.com/dns-query", "94.140.14.14"),
    PLAIN("Plain DNS", "Unencrypted 1.1.1.1 — your ISP can see and alter it", null, "1.1.1.1"),
}

class DnsResolver(private val mode: DnsMode) {
    private class Entry(val answer: ByteArray, val expires: Long)
    private val cache = ConcurrentHashMap<String, Entry>()

    /** Answers a raw DNS query message (wire format), or null when every route failed. */
    fun query(q: ByteArray): ByteArray? {
        if (q.size < 12) return null
        val key = String(q, 2, q.size - 2, Charsets.ISO_8859_1)
        val now = System.currentTimeMillis()
        cache[key]?.takeIf { it.expires > now }?.let { return withId(it.answer, q) }

        val answer = mode.dohUrl?.let { runCatching { doh(it, q) }.getOrNull() }
            ?: runCatching { udp(mode.plain, q) }.getOrNull()
            ?: return null
        if (cache.size > 2000) cache.clear()
        cache[key] = Entry(answer, now + CACHE_MS)
        return withId(answer, q)
    }

    /** Resolves a host name through the configured DNS (A first, then AAAA). */
    fun resolve(name: String): List<InetAddress> {
        name.toIpLiteralOrNull()?.let { return listOf(it) }
        for (type in intArrayOf(1, 28)) {
            val resp = query(buildQuery(name, type)) ?: continue
            val ips = parseAddresses(resp)
            if (ips.isNotEmpty()) return ips
        }
        return emptyList()
    }

    private fun doh(url: String, q: ByteArray): ByteArray {
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.connectTimeout = 4000
            c.readTimeout = 4000
            c.requestMethod = "POST"
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/dns-message")
            c.setRequestProperty("Accept", "application/dns-message")
            c.outputStream.use { it.write(q) }
            check(c.responseCode == 200) { "DoH HTTP ${c.responseCode}" }
            return c.inputStream.use { it.readBytes() }
        } finally {
            c.disconnect()
        }
    }

    private fun udp(server: String, q: ByteArray): ByteArray = DatagramSocket().use { s ->
        s.soTimeout = 3000
        s.send(DatagramPacket(q, q.size, InetSocketAddress(InetAddress.getByName(server), 53)))
        val buf = ByteArray(4096)
        val p = DatagramPacket(buf, buf.size)
        s.receive(p)
        buf.copyOf(p.length)
    }

    companion object {
        private const val CACHE_MS = 60_000L

        private fun withId(answer: ByteArray, q: ByteArray) = answer.copyOf().also { it[0] = q[0]; it[1] = q[1] }

        fun buildQuery(name: String, type: Int): ByteArray {
            val o = ByteArrayOutputStream()
            val id = Random.nextInt(0x10000)
            o.write(byteArrayOf((id shr 8).toByte(), id.toByte(), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            for (label in name.trimEnd('.').split('.')) {
                val b = label.toByteArray()
                o.write(b.size); o.write(b)
            }
            o.write(byteArrayOf(0, (type shr 8).toByte(), type.toByte(), 0, 1))
            return o.toByteArray()
        }

        fun parseAddresses(r: ByteArray): List<InetAddress> {
            fun u16(i: Int) = ((r[i].toInt() and 0xff) shl 8) or (r[i + 1].toInt() and 0xff)
            fun skipName(start: Int): Int {
                var p = start
                while (p < r.size) {
                    val len = r[p].toInt() and 0xff
                    if (len == 0) return p + 1
                    if (len and 0xc0 == 0xc0) return p + 2
                    p += len + 1
                }
                return p
            }
            val out = ArrayList<InetAddress>()
            try {
                if (r.size < 12 || (r[3].toInt() and 0x0f) != 0) return out // rcode != NOERROR
                var p = 12
                repeat(u16(4)) { p = skipName(p) + 4 }
                repeat(u16(6)) {
                    p = skipName(p)
                    val type = u16(p); val len = u16(p + 8)
                    p += 10
                    if ((type == 1 && len == 4) || (type == 28 && len == 16)) {
                        out += InetAddress.getByAddress(r.copyOfRange(p, p + len))
                    }
                    p += len
                }
            } catch (_: Exception) {
            }
            return out
        }
    }
}

/** Parses "1.2.3.4" or an IPv6 literal without touching DNS. */
fun String.toIpLiteralOrNull(): InetAddress? {
    val v4 = split('.')
    if (v4.size == 4 && v4.all { it.toIntOrNull() in 0..255 }) {
        return InetAddress.getByAddress(ByteArray(4) { v4[it].toInt().toByte() })
    }
    if (contains(':') && all { it.isLetterOrDigit() || it == ':' || it == '.' }) {
        return runCatching { InetAddress.getByName(this) }.getOrNull()
    }
    return null
}
