package com.unfilter.app.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.util.concurrent.ConcurrentHashMap

/**
 * Auto mode: when a connection made with one method gets blocked, the proxy quietly reconnects and
 * replays the app's first packet with the next method. It can do that because it holds back the
 * server's first answer until it has looked at it, so the app never sees the failed attempts.
 *
 * Only first packets that are safe to send twice take part: a TLS ClientHello, or a plain-HTTP GET/HEAD.
 */
class AutoCheck private constructor(private val tls: Boolean, private val host: String?) {

    /** Why an answer counts as blocked, or null if it looks like the real server. */
    fun problem(b: ByteArray, n: Int): String? {
        if (n <= 0) return "closed before answering"
        if (tls) return when (b[0].toInt()) {
            0x16 -> null // ServerHello
            0x15 -> "TLS alert"
            else -> "not a TLS answer"
        }
        val head = String(b, 0, minOf(n, 4096), Charsets.ISO_8859_1)
        if (!head.startsWith("HTTP/")) return "not an HTTP answer"
        val code = head.substringAfter(' ').take(3).toIntOrNull() ?: return null
        if (code !in 300..399) return null
        // Filters redirect blocked sites to a warning page on another domain
        val location = head.lineSequence().firstOrNull { it.startsWith("location:", ignoreCase = true) }
            ?.substringAfter(':')?.trim() ?: return null
        val to = location.substringAfter("://", "").substringBefore('/').substringBefore(':').lowercase()
        if (to.isEmpty() || host == null) return null // relative redirect: same site
        return if (baseDomain(to) == baseDomain(host)) null else "redirect to $to"
    }

    companion object {
        /** How to judge the answer to [first], or null when this connection can't be retried safely. */
        fun of(first: ByteArray): AutoCheck? = when {
            Tls.isClientHello(first) -> AutoCheck(true, Tls.findSni(first)?.let { String(first, it[0], it[1], Charsets.ISO_8859_1) })
            Http.isRequest(first) && (first.startsWith("GET ") || first.startsWith("HEAD ")) ->
                AutoCheck(false, Http.findHost(first)?.let { String(first, it[0], it[1], Charsets.ISO_8859_1) })
            else -> null
        }

        /** The site name the first packet asks for (SNI or Host), lower-case. */
        fun siteName(first: ByteArray): String? = when {
            Tls.isClientHello(first) -> Tls.findSni(first)?.let { String(first, it[0], it[1], Charsets.ISO_8859_1) }
            Http.isRequest(first) -> Http.findHost(first)?.let { String(first, it[0], it[1], Charsets.ISO_8859_1) }
            else -> null
        }?.lowercase()

        /** "m.youtube.com" -> "youtube.com". Good enough to tell "same site" from "somewhere else". */
        fun baseDomain(h: String) = h.trimEnd('.').split('.').takeLast(2).joinToString(".")

        private fun ByteArray.startsWith(p: String) = size >= p.length && p.indices.all { this[it] == p[it].code.toByte() }
    }
}

/** Which method last worked for each site, so the next connection starts with it. */
object AutoMemory {
    private const val MAX = 2000
    private val map = ConcurrentHashMap<String, Strategy>()
    private val _count = MutableStateFlow(0)
    val count: StateFlow<Int> = _count

    fun get(site: String): Strategy? = map[site]

    /** Everything learned, sorted by site. */
    fun entries(): List<Pair<String, Strategy>> = map.entries.map { it.key to it.value }.sortedBy { it.first }

    fun remember(site: String, s: Strategy) {
        if (map.size >= MAX && !map.containsKey(site)) map.keys.firstOrNull()?.let { map.remove(it) }
        map[site] = s
        _count.value = map.size
    }

    fun forget(site: String) {
        if (map.remove(site) != null) _count.value = map.size
    }

    fun clear() {
        map.clear()
        _count.value = 0
    }

    /** Methods to try, in order: what worked last time, the user's method, then the fallbacks. */
    fun order(site: String, preferred: Strategy, fallbacks: List<Strategy>, max: Int): List<Strategy> =
        (listOfNotNull(map[site], preferred) + fallbacks).distinct().take(max)

    /** One line per site: "name<TAB>encoded method". */
    fun dump(): List<String> = map.map { (k, v) -> "$k\t${v.encode()}" }

    fun load(lines: List<String>) {
        for (l in lines) {
            val k = l.substringBefore('\t', "")
            if (k.isEmpty()) continue
            runCatching { Strategy.decode(l.substringAfter('\t')) }.getOrNull()?.let { map[k] = it }
        }
        _count.value = map.size
    }
}
