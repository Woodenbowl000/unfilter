package com.unfilter.app.core

/**
 * How the first packet of a connection (TLS ClientHello / HTTP request) is cut up and sent.
 * DPI boxes usually read the site name from that one packet; if the name never appears whole in a
 * single packet (or a packet the box sees is never delivered) the filter can't match it, while the
 * real server reassembles the TCP stream as normal.
 */
enum class Method {
    /** Send the piece as its own TCP segment. */
    SPLIT,
    /** Send the piece with TTL 1, so it dies at the first router; the kernel resends it later, out of order. */
    DISORDER,
    /** Send the piece plus one "urgent" (out-of-band) byte that the server's TCP stack throws away. */
    OOB,
    /** DISORDER and OOB together. */
    DISOOB,
    /**
     * First send a decoy copy of the piece (site name scrambled) with a short TTL: the filter sees a
     * harmless name, the decoy expires before the server, and the kernel later resends the real bytes.
     */
    FAKE,
}

/** Where an offset is counted from. */
enum class Anchor { START, HOST, HOST_MID, HOST_END }

data class Pos(val offset: Int, val anchor: Anchor) {
    fun encode() = "${anchor.name}${if (offset >= 0) "+" else ""}$offset"

    companion object {
        fun decode(s: String): Pos {
            val i = s.indexOfFirst { it == '+' || it == '-' }
            return Pos(s.substring(i).removePrefix("+").toInt(), Anchor.valueOf(s.substring(0, i)))
        }
    }
}

data class Cut(val method: Method, val pos: Pos)

data class Strategy(
    val cuts: List<Cut> = emptyList(),
    /**
     * Split the TLS record into several records at these positions (the TCP stream stays one piece).
     * Fully standard TLS; filters that don't reassemble records can't read the name (Niere et al., IEEE S&P 2025).
     */
    val tlsRecs: List<Pos> = emptyList(),
    /** HTTP only: "Host:" -> "hOsT:" and no space after the colon. Servers accept it, naive filters don't. */
    val httpTricks: Boolean = false,
    /** TTL for DISORDER pieces. */
    val ttl: Int = 1,
    /**
     * TTL for FAKE decoys: high enough to pass the filter, too low to reach the site's server.
     * [AUTO_TTL] measures each server's distance and picks it per server (see [Hops]).
     */
    val fakeTtl: Int = 8,
    /** FAKE decoys carry a TCP MD5 option so the server drops them (then the TTL can stay high). */
    val md5: Boolean = false,
    /**
     * Write TLS 1.3 (0x0304) as the record-layer version of the hello. That field isn't part of the
     * handshake, servers accept it (99% of the top 10k sites), and several filters stop parsing.
     */
    val rv13: Boolean = false,
) {
    /** This strategy with an automatic decoy TTL resolved for a server [hops] away (null = unknown). */
    fun forServer(hops: Int?): Strategy {
        if (fakeTtl != AUTO_TTL) return this
        if (hops == null) return copy(fakeTtl = Hops.FALLBACK_TTL)
        val ttl = Hops.decoyTtl(hops)
            ?: return copy(fakeTtl = Hops.FALLBACK_TTL, cuts = cuts.map { if (it.method == Method.FAKE) it.copy(method = Method.SPLIT) else it })
        return copy(fakeTtl = ttl)
    }

    val needsDistance get() = fakeTtl == AUTO_TTL && cuts.any { it.method == Method.FAKE }

    val isPassThrough get() = cuts.isEmpty() && tlsRecs.isEmpty() && !httpTricks && !rv13

    fun encode(): String = buildList {
        if (cuts.isNotEmpty()) add("cuts=" + cuts.joinToString(",") { "${it.method.name}@${it.pos.encode()}" })
        if (tlsRecs.isNotEmpty()) add("tlsrec=" + tlsRecs.joinToString(",") { it.encode() })
        if (httpTricks) add("http=1")
        if (ttl != 1) add("ttl=$ttl")
        if (fakeTtl != 8) add("fttl=$fakeTtl")
        if (md5) add("md5=1")
        if (rv13) add("rv13=1")
    }.joinToString(";")

    /** Short technical summary, e.g. "disorder@1 · tlsrec@host+1". */
    fun describe(): String {
        fun p(pos: Pos) = when (pos.anchor) {
            Anchor.START -> "${pos.offset}"
            Anchor.HOST -> "host${if (pos.offset >= 0) "+" else ""}${pos.offset}"
            Anchor.HOST_MID -> "mid" + if (pos.offset != 0) "%+d".format(pos.offset) else ""
            Anchor.HOST_END -> "end" + if (pos.offset != 0) "%+d".format(pos.offset) else ""
        }
        val parts = cuts.map {
            "${it.method.name.lowercase()}@${p(it.pos)}" +
                if (it.method == Method.FAKE) " ttl" + (if (fakeTtl == AUTO_TTL) "-auto" else "$fakeTtl") + (if (md5) " md5" else "") else ""
        } +
            listOfNotNull(
                tlsRecs.takeIf { it.isNotEmpty() }?.let { r -> "tlsrec@" + r.joinToString(",") { p(it) } },
                if (rv13) "rec-ver1.3" else null,
                if (httpTricks) "http-case" else null,
            )
        return if (parts.isEmpty()) "no changes" else parts.joinToString(" · ")
    }

    companion object {
        /** fakeTtl value meaning "measure the distance to each server". */
        const val AUTO_TTL = 0

        fun decode(s: String): Strategy {
            var st = Strategy()
            for (kv in s.split(';').filter { it.contains('=') }) {
                val (k, v) = kv.split('=', limit = 2)
                st = when (k) {
                    "cuts" -> st.copy(cuts = v.split(',').filter { it.isNotBlank() }.map {
                        val (m, pos) = it.split('@', limit = 2)
                        Cut(Method.valueOf(m), Pos.decode(pos))
                    })
                    "tlsrec" -> st.copy(tlsRecs = v.split(',').filter { it.isNotBlank() }.map { Pos.decode(it) })
                    "http" -> st.copy(httpTricks = v == "1")
                    "ttl" -> st.copy(ttl = v.toInt().coerceIn(1, 64))
                    "fttl" -> st.copy(fakeTtl = v.toInt().coerceIn(AUTO_TTL, 64))
                    "md5" -> st.copy(md5 = v == "1")
                    "rv13" -> st.copy(rv13 = v == "1")
                    else -> st
                }
            }
            return st
        }
    }
}

data class Preset(val id: String, val name: String, val blurb: String, val strategy: Strategy)

object Presets {
    private fun s(vararg cuts: Cut, recs: List<Pos> = emptyList(), fakeTtl: Int = 8, md5: Boolean = false, rv13: Boolean = false) =
        Strategy(cuts.toList(), recs, httpTricks = true, fakeTtl = fakeTtl, md5 = md5, rv13 = rv13)
    private val host1 = Pos(1, Anchor.HOST)
    private val mid = Pos(0, Anchor.HOST_MID)
    private val start1 = Pos(1, Anchor.START)
    /** Just past the site name: the decoy carries a complete (scrambled) name. */
    private val end1 = Pos(1, Anchor.HOST_END)
    private val end0 = Pos(0, Anchor.HOST_END)

    /** Set at start-up: whether this phone's kernel can send decoys the server drops (TCP MD5 option). */
    @Volatile var md5Available = false

    private val signedFake = Preset("fake-signed", "Fake packet, server-dropped",
        "Decoy the site's server throws away by itself: no range to tune",
        s(Cut(Method.FAKE, end1), fakeTtl = 64, md5 = true))

    /** Ordered gentlest first: the finder prefers the earlier one when two work equally well. */
    val all: List<Preset> get() = base + if (md5Available) listOf(signedFake) else emptyList()

    private val base = listOf(
        Preset("split", "Split", "Sends the site name in two pieces", s(Cut(Method.SPLIT, host1))),
        Preset("split-mid", "Split in the middle", "Cuts right through the site name", s(Cut(Method.SPLIT, mid))),
        Preset("multisplit", "Split in three", "The site name travels in three separate pieces",
            s(Cut(Method.SPLIT, host1), Cut(Method.SPLIT, mid), Cut(Method.SPLIT, end0))),
        Preset("tlsrec", "Record split", "Splits the encrypted-hello record in two", s(recs = listOf(host1))),
        Preset("tls13", "TLS 1.3 record label", "Labels the hello as TLS 1.3; many filters stop reading",
            s(rv13 = true)),
        Preset("tlsrec-multi", "Record split in three", "The site name is spread over three records",
            s(recs = listOf(host1, mid, end0))),
        Preset("tlsrec-tcp", "Record + packet split", "Two records, two packets, TLS 1.3 label: research-backed combo",
            s(Cut(Method.SPLIT, host1), recs = listOf(host1), rv13 = true)),
        Preset("disorder", "Disorder", "Sends the first piece late, out of order", s(Cut(Method.DISORDER, start1))),
        Preset("disorder-host", "Disorder at name", "Out-of-order cut at the site name", s(Cut(Method.DISORDER, host1))),
        Preset("mixed", "Record split + disorder", "Strong combo that works on most networks",
            s(Cut(Method.DISORDER, start1), recs = listOf(host1))),
        Preset("oob", "Out-of-band byte", "Adds a junk byte the filter sees but the site ignores",
            s(Cut(Method.OOB, host1))),
        Preset("disoob", "Disorder + out-of-band", "Out-of-order piece carrying a junk byte",
            s(Cut(Method.DISOOB, host1))),
        // Decoys: the right TTL depends on how far the site's server is, so the finder tries three
        Preset("fake", "Fake packet", "Shows the filter a decoy for a harmless site; range measured per server",
            s(Cut(Method.FAKE, end1), fakeTtl = Strategy.AUTO_TTL)),
        Preset("fake-far", "Fake packet, fixed range", "Decoy with the classic fixed range (8 hops)",
            s(Cut(Method.FAKE, end1), fakeTtl = 8)),
        Preset("fake-near", "Fake packet, short range", "Decoy for sites whose servers are close by",
            s(Cut(Method.FAKE, end1), fakeTtl = 5)),
        Preset("fake-nearest", "Fake packet, shortest range", "Decoy that expires almost immediately",
            s(Cut(Method.FAKE, end1), fakeTtl = 3)),
        Preset("fake-mixed", "Fake + record split", "Decoy plus a split record, for strict filters",
            s(Cut(Method.FAKE, end1), recs = listOf(host1), fakeTtl = Strategy.AUTO_TTL)),
        Preset("heavy", "Heavy", "Every trick at once, for stubborn filters",
            s(Cut(Method.DISORDER, start1), Cut(Method.SPLIT, mid), recs = listOf(host1, end0), rv13 = true)),
    )

    const val DEFAULT_ID = "mixed"
    const val CUSTOM_ID = "custom"

    fun byId(id: String) = all.firstOrNull { it.id == id }

    /**
     * What auto mode falls back on after the chosen method: one of each kind of trick, most likely to
     * work first (record fragmentation and the TLS 1.3 label beat every middlebox in Niere et al. 2025).
     */
    val autoFallbacks: List<Strategy>
        get() = (listOfNotNull(signedFake.takeIf { md5Available }?.id) +
            listOf("mixed", "tlsrec-tcp", "fake", "tlsrec-multi", "disorder-host", "fake-mixed", "multisplit", "disoob"))
            .map { byId(it)!!.strategy }
}
