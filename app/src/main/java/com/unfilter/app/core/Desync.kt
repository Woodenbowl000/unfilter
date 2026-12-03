package com.unfilter.app.core

private fun ByteArray.u8(i: Int) = this[i].toInt() and 0xff
private fun ByteArray.u16(i: Int) = (u8(i) shl 8) or u8(i + 1)

/** Finds the site name inside a TLS ClientHello. */
object Tls {
    fun isClientHello(b: ByteArray, n: Int = b.size) =
        n >= 6 && b[0] == 0x16.toByte() && b[1] == 0x03.toByte() && b[5] == 0x01.toByte()

    /** Bytes needed for the whole first record (header + body). */
    fun recordSize(b: ByteArray) = 5 + b.u16(3)

    /** [offset, length] of the SNI host name, or null if absent/truncated. */
    fun findSni(b: ByteArray, n: Int = b.size): IntArray? {
        if (!isClientHello(b, n)) return null
        var p = 5 + 4 + 2 + 32 // record header, handshake header, version, random
        if (p + 1 > n) return null
        p += 1 + b.u8(p) // session id
        if (p + 2 > n) return null
        p += 2 + b.u16(p) // cipher suites
        if (p + 1 > n) return null
        p += 1 + b.u8(p) // compression methods
        if (p + 2 > n) return null
        val end = minOf(n, p + 2 + b.u16(p))
        p += 2
        while (p + 4 <= end) {
            val type = b.u16(p)
            val len = b.u16(p + 2)
            p += 4
            if (type == 0) { // server_name: list length(2) name type(1) name length(2) name
                if (p + 5 > n) return null
                val nameLen = b.u16(p + 3)
                val off = p + 5
                return if (off + nameLen <= n) intArrayOf(off, nameLen) else null
            }
            p += len
        }
        return null
    }

    /** Splits the first TLS record at [at] (absolute buffer offset) into two records. */
    /**
     * Rebuilds the first record of [b] as several records, cut at [at] (absolute offsets inside that
     * record's body, ascending). With [version], every record header carries that version. Bytes after
     * the first record are kept as they are.
     */
    fun fragment(b: ByteArray, at: List<Int>, version: Int? = null): ByteArray {
        val end = recordSize(b)
        val bounds = listOf(5) + at.filter { it in 6 until end }.distinct().sorted() + end
        val out = java.io.ByteArrayOutputStream(b.size + 5 * (bounds.size - 2))
        for (i in 0 until bounds.size - 1) {
            val len = bounds[i + 1] - bounds[i]
            out.write(b[0].toInt())
            if (version != null) { out.write(version shr 8); out.write(version and 0xff) }
            else { out.write(b[1].toInt()); out.write(b[2].toInt()) }
            out.write(len shr 8); out.write(len and 0xff)
            out.write(b, bounds[i], len)
        }
        out.write(b, end, b.size - end)
        return out.toByteArray()
    }

    fun splitRecord(b: ByteArray, at: Int): ByteArray {
        val bodyLen = b.u16(3)
        val firstBody = at - 5
        val out = ByteArray(b.size + 5)
        System.arraycopy(b, 0, out, 0, 3)
        out[3] = (firstBody shr 8).toByte(); out[4] = firstBody.toByte()
        System.arraycopy(b, 5, out, 5, firstBody)
        System.arraycopy(b, 0, out, at, 3)
        val rest = bodyLen - firstBody
        out[at + 3] = (rest shr 8).toByte(); out[at + 4] = rest.toByte()
        System.arraycopy(b, at, out, at + 5, b.size - at)
        return out
    }
}

/** Finds and lightly disguises the Host header of a plain-HTTP request. */
object Http {
    private val methods = listOf("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ")

    fun isRequest(b: ByteArray, n: Int = b.size): Boolean {
        val head = String(b, 0, minOf(n, 8), Charsets.ISO_8859_1)
        return methods.any { head.startsWith(it) }
    }

    private fun hostHeader(b: ByteArray): Int {
        val s = String(b, Charsets.ISO_8859_1)
        return s.indexOf("\r\nhost:", ignoreCase = true).let { if (it < 0) -1 else it + 2 }
    }

    /** [offset, length] of the Host header value. */
    fun findHost(b: ByteArray): IntArray? {
        val h = hostHeader(b)
        if (h < 0) return null
        var p = h + 5
        while (p < b.size && (b[p] == ' '.code.toByte() || b[p] == '\t'.code.toByte())) p++
        var e = p
        while (e < b.size && b[e] != '\r'.code.toByte() && b[e] != ':'.code.toByte()) e++
        return if (e > p) intArrayOf(p, e - p) else null
    }

    /** "Host: x" -> "hOsT:x". Valid HTTP (header names are case-insensitive, the space is optional). */
    fun disguise(b: ByteArray): ByteArray {
        val h = hostHeader(b)
        if (h < 0) return b
        val out = b.copyOf()
        "hOsT".forEachIndexed { i, c -> out[h + i] = c.code.toByte() }
        return if (h + 5 < out.size && out[h + 5] == ' '.code.toByte()) out.copyOfRange(0, h + 5) + out.copyOfRange(h + 6, out.size)
        else out
    }
}

/** One piece of the first packet and how to send it (null = plain send). [fake] is the decoy for FAKE. */
class Segment(val data: ByteArray, val method: Method?, val fake: ByteArray? = null)

/**
 * Realistic decoys. The decoy is the real first packet with only the site name swapped for a real,
 * harmless domain of exactly the same length, so every length field and offset stays valid and the filter
 * sees a complete, well-formed hello (same browser fingerprint) for an innocent site. For TLS the random
 * and session id are refreshed too, so it doesn't look like a copy of the real hello.
 */
object Decoy {
    /** Harmless, widely reachable domains, longest first. */
    private val BASES = listOf("microsoft.com", "google.com", "apple.com", "iana.org", "who.int", "w3.org")
    private const val LETTERS = "abcdefghijklmnopqrstuvwxyz"

    /** A plausible harmless name of exactly [len] characters, or null if none fits (very short names). */
    fun nameOfLength(len: Int, rnd: kotlin.random.Random = kotlin.random.Random): String? {
        BASES.firstOrNull { it.length == len }?.let { return it }
        BASES.firstOrNull { it.length + 4 == len }?.let { return "www.$it" }
        val b = BASES.firstOrNull { len - it.length - 1 >= 1 } ?: return null
        val sb = StringBuilder()
        var left = len - b.length - 1 // label(s) + "."
        while (left > 63) { // DNS labels are at most 63 characters
            repeat(50) { sb.append(LETTERS[rnd.nextInt(LETTERS.length)]) }
            sb.append('.'); left -= 51
        }
        repeat(left) { sb.append(LETTERS[rnd.nextInt(LETTERS.length)]) }
        return "$sb.$b"
    }

    /** The decoy for [buf], whose site name is at [host] (offset, length). Same size as [buf]. */
    fun make(buf: ByteArray, host: IntArray?, tls: Boolean, rnd: kotlin.random.Random = kotlin.random.Random): ByteArray {
        if (host == null || host[0] + host[1] > buf.size) return Fake.scramble(buf, host, rnd)
        val name = nameOfLength(host[1], rnd) ?: return Fake.scramble(buf, host, rnd)
        val out = buf.copyOf()
        name.forEachIndexed { i, c -> out[host[0] + i] = c.code.toByte() }
        if (tls && Tls.isClientHello(out) && out.size >= 44) {
            for (i in 11 until 43) out[i] = rnd.nextInt(256).toByte() // client random
            val sid = out[43].toInt() and 0xff
            if (sid in 1..32 && 44 + sid <= minOf(out.size, host[0])) {
                for (i in 44 until 44 + sid) out[i] = rnd.nextInt(256).toByte()
            }
        }
        return out
    }
}

object Fake {
    private val letters = "abcdefghijklmnopqrstuvwxyz"

    /** Copy of [buf] with the site name replaced by random letters of the same length (dots kept). */
    fun scramble(buf: ByteArray, host: IntArray?, rnd: kotlin.random.Random = kotlin.random.Random): ByteArray {
        val out = buf.copyOf()
        if (host == null) return out
        for (i in host[0] until minOf(host[0] + host[1], out.size)) {
            val c = out[i].toInt().toChar()
            out[i] = when {
                c == '.' || c == '-' -> out[i]
                c.isDigit() -> ('0' + rnd.nextInt(10)).code.toByte()
                else -> letters[rnd.nextInt(letters.length)].code.toByte()
            }
        }
        return out
    }
}

object Planner {
    /** Cuts the client's first chunk into segments according to [s]. Unknown protocols pass through. */
    fun plan(input: ByteArray, s: Strategy): List<Segment> {
        if (s.isPassThrough) return listOf(Segment(input, null))
        val tls = Tls.isClientHello(input)
        val http = !tls && Http.isRequest(input)
        if (!tls && !http) return listOf(Segment(input, null))

        var buf = if (http && s.httpTricks) Http.disguise(input) else input
        val host = if (tls) Tls.findSni(buf) else Http.findHost(buf)

        fun resolve(p: Pos): Int? = when (p.anchor) {
            Anchor.START -> p.offset
            Anchor.HOST -> host?.let { it[0] + p.offset }
            Anchor.HOST_MID -> host?.let { it[0] + it[1] / 2 + p.offset }
            Anchor.HOST_END -> host?.let { it[0] + it[1] + p.offset }
        }

        var cuts = s.cuts.mapNotNull { c -> resolve(c.pos)?.let { it to c.method } }
        var fakeBuf = if (s.cuts.any { it.method == Method.FAKE }) Decoy.make(buf, host, tls) else null
        if (tls && (s.tlsRecs.isNotEmpty() || s.rv13)) {
            val recEnd = Tls.recordSize(buf)
            val at = s.tlsRecs.mapNotNull { resolve(it) }.filter { it in 6 until recEnd }.distinct().sorted()
            if (recEnd <= buf.size && (at.isNotEmpty() || s.rv13)) {
                val ver = if (s.rv13) 0x0304 else null
                buf = Tls.fragment(buf, at, ver)
                fakeBuf = fakeBuf?.let { Tls.fragment(it, at, ver) }
                // Each new 5-byte header shifts what follows; a TCP cut exactly at a record split stays
                // before the new header, so that record starts its own packet
                cuts = cuts.map { (p, m) -> (p + 5 * at.count { it < p }) to m }
            }
        }
        // A cut past the end (e.g. "after the name" when the name is the last thing in the hello, which
        // happens since browsers shuffle extensions) moves to the last byte instead of being dropped
        val size = buf.size
        cuts = cuts.map { (p, m) -> (if (p >= size) size - 1 else p) to m }
        cuts = cuts.filter { it.first in 1 until buf.size }.sortedBy { it.first }.distinctBy { it.first }

        val out = ArrayList<Segment>(cuts.size + 1)
        var start = 0
        for ((p, m) in cuts) {
            out += Segment(buf.copyOfRange(start, p), m, if (m == Method.FAKE) fakeBuf?.copyOfRange(start, p) else null)
            start = p
        }
        out += Segment(buf.copyOfRange(start, buf.size), null)
        return out
    }
}

/** The low-level socket operations a plan needs; Android implementation in SocketWire. */
interface Wire {
    fun send(b: ByteArray)
    /** Sends b plus one urgent byte (the server drops it from the stream). */
    fun sendWithOob(b: ByteArray)
    /**
     * Sends [fake] with [ttl] (and, with [md5], a TCP MD5 option that makes the server drop it), then makes
     * any retransmission of that range carry [real] with [defTtl].
     */
    fun sendFake(real: ByteArray, fake: ByteArray, ttl: Int, defTtl: Int, md5: Boolean)
    fun setTtl(ttl: Int)
    fun defaultTtl(): Int
}

object Sender {
    fun send(segments: List<Segment>, wire: Wire, s: Strategy) {
        var def = -1
        for (seg in segments) {
            when (seg.method) {
                null, Method.SPLIT -> wire.send(seg.data)
                Method.OOB -> wire.sendWithOob(seg.data)
                Method.FAKE -> {
                    if (def < 0) def = wire.defaultTtl()
                    // "auto" is normally resolved per server before planning; never send TTL 0 if it wasn't
                    val ttl = if (s.fakeTtl == Strategy.AUTO_TTL) Hops.FALLBACK_TTL else s.fakeTtl
                    wire.sendFake(seg.data, seg.fake ?: seg.data, ttl, def, s.md5)
                }
                Method.DISORDER, Method.DISOOB -> {
                    if (def < 0) def = wire.defaultTtl()
                    wire.setTtl(s.ttl)
                    if (seg.method == Method.DISORDER) wire.send(seg.data) else wire.sendWithOob(seg.data)
                    wire.setTtl(def)
                }
            }
        }
    }
}
