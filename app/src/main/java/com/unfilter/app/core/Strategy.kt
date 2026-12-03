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
    /** Split the TLS record itself in two at this position (the TCP stream stays one piece). */
    val tlsRec: Pos? = null,
    /** HTTP only: "Host:" -> "hOsT:" and no space after the colon. Servers accept it, naive filters don't. */
    val httpTricks: Boolean = false,
    /** TTL for DISORDER pieces. */
    val ttl: Int = 1,
    /** TTL for FAKE decoys: high enough to pass the filter, too low to reach the site's server. */
    val fakeTtl: Int = 8,
) {
    val isPassThrough get() = cuts.isEmpty() && tlsRec == null && !httpTricks

    fun encode(): String = buildList {
        if (cuts.isNotEmpty()) add("cuts=" + cuts.joinToString(",") { "${it.method.name}@${it.pos.encode()}" })
        tlsRec?.let { add("tlsrec=${it.encode()}") }
        if (httpTricks) add("http=1")
        if (ttl != 1) add("ttl=$ttl")
        if (fakeTtl != 8) add("fttl=$fakeTtl")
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
            "${it.method.name.lowercase()}@${p(it.pos)}" + if (it.method == Method.FAKE) " ttl$fakeTtl" else ""
        } +
            listOfNotNull(tlsRec?.let { "tlsrec@${p(it)}" }, if (httpTricks) "http-case" else null)
        return if (parts.isEmpty()) "no changes" else parts.joinToString(" · ")
    }

    companion object {
        fun decode(s: String): Strategy {
            var st = Strategy()
            for (kv in s.split(';').filter { it.contains('=') }) {
                val (k, v) = kv.split('=', limit = 2)
                st = when (k) {
                    "cuts" -> st.copy(cuts = v.split(',').filter { it.isNotBlank() }.map {
                        val (m, pos) = it.split('@', limit = 2)
                        Cut(Method.valueOf(m), Pos.decode(pos))
                    })
                    "tlsrec" -> st.copy(tlsRec = Pos.decode(v))
                    "http" -> st.copy(httpTricks = v == "1")
                    "ttl" -> st.copy(ttl = v.toInt().coerceIn(1, 64))
                    "fttl" -> st.copy(fakeTtl = v.toInt().coerceIn(1, 64))
                    else -> st
                }
            }
            return st
        }
    }
}

data class Preset(val id: String, val name: String, val blurb: String, val strategy: Strategy)

object Presets {
    private fun s(vararg cuts: Cut, tlsRec: Pos? = null, fakeTtl: Int = 8) =
        Strategy(cuts.toList(), tlsRec, httpTricks = true, fakeTtl = fakeTtl)
    private val host1 = Pos(1, Anchor.HOST)
    private val mid = Pos(0, Anchor.HOST_MID)
    private val start1 = Pos(1, Anchor.START)
    /** Just past the site name: the decoy carries a complete (scrambled) name. */
    private val end1 = Pos(1, Anchor.HOST_END)

    /** Ordered gentlest first: the finder prefers the earlier one when two work equally well. */
    val all = listOf(
        Preset("split", "Split", "Sends the site name in two pieces", s(Cut(Method.SPLIT, host1))),
        Preset("split-mid", "Split in the middle", "Cuts right through the site name", s(Cut(Method.SPLIT, mid))),
        Preset("tlsrec", "Record split", "Splits the encrypted-hello record in two", s(tlsRec = host1)),
        Preset("disorder", "Disorder", "Sends the first piece late, out of order", s(Cut(Method.DISORDER, start1))),
        Preset("disorder-host", "Disorder at name", "Out-of-order cut at the site name", s(Cut(Method.DISORDER, host1))),
        Preset("mixed", "Record split + disorder", "Strong combo that works on most networks",
            s(Cut(Method.DISORDER, start1), tlsRec = host1)),
        Preset("oob", "Out-of-band byte", "Adds a junk byte the filter sees but the site ignores",
            s(Cut(Method.OOB, host1))),
        Preset("disoob", "Disorder + out-of-band", "Out-of-order piece carrying a junk byte",
            s(Cut(Method.DISOOB, host1))),
        // Decoys: the right TTL depends on how far the site's server is, so the finder tries three
        Preset("fake", "Fake packet", "Shows the filter a decoy with a harmless site name",
            s(Cut(Method.FAKE, end1), fakeTtl = 8)),
        Preset("fake-near", "Fake packet, short range", "Decoy for sites whose servers are close by",
            s(Cut(Method.FAKE, end1), fakeTtl = 5)),
        Preset("fake-nearest", "Fake packet, shortest range", "Decoy that expires almost immediately",
            s(Cut(Method.FAKE, end1), fakeTtl = 3)),
        Preset("fake-mixed", "Fake + record split", "Decoy plus a split record, for strict filters",
            s(Cut(Method.FAKE, end1), tlsRec = host1, fakeTtl = 8)),
        Preset("heavy", "Heavy", "Every trick at once, for stubborn filters",
            s(Cut(Method.DISORDER, start1), Cut(Method.SPLIT, mid), tlsRec = host1)),
    )

    const val DEFAULT_ID = "mixed"
    const val CUSTOM_ID = "custom"

    fun byId(id: String) = all.firstOrNull { it.id == id }

    /** What auto mode falls back on after the chosen method: one of each kind of trick, strongest first. */
    val autoFallbacks: List<Strategy> =
        listOf("mixed", "fake", "disorder-host", "fake-mixed", "split", "disoob", "fake-near").map { byId(it)!!.strategy }
}
