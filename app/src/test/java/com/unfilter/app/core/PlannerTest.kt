package com.unfilter.app.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class PlannerTest {

    /** A minimal but well-formed TLS 1.2-style ClientHello with an SNI extension and one other extension. */
    private fun clientHello(host: String, sniLast: Boolean = false): ByteArray {
        fun u16(n: Int) = byteArrayOf((n shr 8).toByte(), n.toByte())
        val name = host.toByteArray()
        val sni = u16(0) + u16(name.size + 5) + u16(name.size + 3) + byteArrayOf(0) + u16(name.size) + name
        val other = u16(0x0b) + u16(2) + byteArrayOf(1, 0)
        val exts = if (sniLast) other + sni else sni + other
        val body = ByteArrayOutputStream().apply {
            write(byteArrayOf(3, 3)); write(ByteArray(32) { it.toByte() })
            write(32); write(ByteArray(32) { 7 })
            write(u16(4)); write(byteArrayOf(0x13, 1, 0x13, 2))
            write(byteArrayOf(1, 0))
            write(u16(exts.size)); write(exts)
        }.toByteArray()
        val hs = byteArrayOf(1, 0, (body.size shr 8).toByte(), body.size.toByte()) + body
        return byteArrayOf(0x16, 3, 1) + u16(hs.size) + hs
    }

    private fun join(segs: List<Segment>) = segs.fold(ByteArray(0)) { a, s -> a + s.data }

    @Test fun findsSni() {
        val ch = clientHello("example.com")
        val (off, len) = Tls.findSni(ch)!!.let { it[0] to it[1] }
        assertEquals("example.com", String(ch, off, len))
    }

    @Test fun truncatedHelloHasNoSni() {
        assertNull(Tls.findSni(clientHello("example.com").copyOf(60)))
    }

    @Test fun splitAtHost() {
        val ch = clientHello("blocked.example")
        val off = Tls.findSni(ch)!![0]
        val segs = Planner.plan(ch, Strategy(listOf(Cut(Method.SPLIT, Pos(1, Anchor.HOST)))))
        assertEquals(2, segs.size)
        assertEquals(off + 1, segs[0].data.size)
        assertEquals(Method.SPLIT, segs[0].method)
        assertNull(segs[1].method)
        assertArrayEquals(ch, join(segs))
    }

    @Test fun splitInMiddleOfName() {
        val ch = clientHello("abcdefgh.com") // 12 chars -> middle at +6
        val off = Tls.findSni(ch)!![0]
        val segs = Planner.plan(ch, Strategy(listOf(Cut(Method.SPLIT, Pos(0, Anchor.HOST_MID)))))
        assertEquals(off + 6, segs[0].data.size)
    }

    @Test fun tlsRecordSplitMakesTwoValidRecords() {
        val ch = clientHello("blocked.example")
        val at = Tls.findSni(ch)!![0] + 1
        val out = join(Planner.plan(ch, Strategy(tlsRecs = listOf(Pos(1, Anchor.HOST)))))
        assertEquals(ch.size + 5, out.size)
        val len1 = ((out[3].toInt() and 0xff) shl 8) or (out[4].toInt() and 0xff)
        assertEquals(at - 5, len1)
        // second record header right after the first record
        assertEquals(0x16.toByte(), out[at]); assertEquals(3.toByte(), out[at + 1])
        val len2 = ((out[at + 3].toInt() and 0xff) shl 8) or (out[at + 4].toInt() and 0xff)
        assertEquals(ch.size - 5, len1 + len2)
        // payloads joined back == original handshake
        val payload = out.copyOfRange(5, at) + out.copyOfRange(at + 5, out.size)
        assertArrayEquals(ch.copyOfRange(5, ch.size), payload)
    }

    @Test fun mixedPresetCutsBeforeRecordSplit() {
        val ch = clientHello("blocked.example")
        val segs = Planner.plan(ch, Presets.byId("mixed")!!.strategy)
        assertEquals(2, segs.size)
        assertEquals(1, segs[0].data.size)
        assertEquals(Method.DISORDER, segs[0].method)
        assertEquals(ch.size + 5, join(segs).size)
    }

    @Test fun cutAfterRecordSplitIsShifted() {
        val ch = clientHello("blocked.example")
        val sni = Tls.findSni(ch)!![0]
        val s = Strategy(listOf(Cut(Method.SPLIT, Pos(4, Anchor.HOST))), tlsRecs = listOf(Pos(1, Anchor.HOST)))
        val segs = Planner.plan(ch, s)
        assertEquals(sni + 4 + 5, segs[0].data.size)
        // the cut lands on the same name byte as before the 5-byte header was inserted
        assertEquals(ch[sni + 4], segs[1].data[0])
    }

    @Test fun unknownProtocolPassesThrough() {
        val data = "SSH-2.0-OpenSSH\r\n".toByteArray()
        val segs = Planner.plan(data, Presets.byId("heavy")!!.strategy)
        assertEquals(1, segs.size)
        assertNull(segs[0].method)
        assertArrayEquals(data, segs[0].data)
    }

    @Test fun httpHostDisguised() {
        val req = "GET / HTTP/1.1\r\nHost: blocked.example\r\nAccept: */*\r\n\r\n".toByteArray()
        val out = String(join(Planner.plan(req, Strategy(listOf(Cut(Method.SPLIT, Pos(2, Anchor.HOST))), httpTricks = true))))
        assertTrue(out, out.contains("\r\nhOsT:blocked.example\r\n"))
        val host = Http.findHost(out.toByteArray())!!
        assertEquals("blocked.example", out.substring(host[0], host[0] + host[1]))
    }

    @Test fun presetsRoundTrip() {
        for (p in Presets.all) assertEquals(p.id, p.strategy, Strategy.decode(p.strategy.encode()))
        val odd = Strategy(listOf(Cut(Method.OOB, Pos(-2, Anchor.HOST_MID))), ttl = 3)
        assertEquals(odd, Strategy.decode(odd.encode()))
    }

    @Test fun senderSetsAndRestoresTtl() {
        val log = ArrayList<String>()
        val wire = object : Wire {
            override fun send(b: ByteArray) { log += "send${b.size}" }
            override fun sendWithOob(b: ByteArray) { log += "oob${b.size}" }
            override fun sendFake(real: ByteArray, fake: ByteArray, ttl: Int, defTtl: Int, md5: Boolean) { log += "fake${real.size}ttl$ttl" }
            override fun setTtl(ttl: Int) { log += "ttl$ttl" }
            override fun defaultTtl() = 64
        }
        val s = Strategy(listOf(Cut(Method.DISORDER, Pos(1, Anchor.START)), Cut(Method.OOB, Pos(3, Anchor.START))))
        Sender.send(Planner.plan(clientHello("a.example"), s), wire, s)
        assertEquals(listOf("ttl1", "send1", "ttl64", "oob2"), log.take(4))
        assertTrue(log.last().startsWith("send"))
    }

    @Test fun fakeDecoyHidesNameButKeepsLayout() {
        val ch = clientHello("blocked.example")
        val (off, len) = Tls.findSni(ch)!!.let { it[0] to it[1] }
        val s = Presets.byId("fake")!!.strategy
        val segs = Planner.plan(ch, s)
        assertEquals(2, segs.size)
        val first = segs[0]
        assertEquals(Method.FAKE, first.method)
        assertEquals(off + len + 1, first.data.size) // decoy covers the whole name
        val fake = first.fake!!
        assertEquals(first.data.size, fake.size)
        val fakeName = String(fake, off, len)
        assertTrue(fakeName != "blocked.example")
        assertTrue("not a harmless real domain: $fakeName", fakeName.endsWith(".microsoft.com"))
        // the decoy is a complete, valid hello: same layout, and a parser finds the harmless name in it
        assertArrayEquals(ch.copyOfRange(0, 11), fake.copyOfRange(0, 11)) // record + handshake header, version
        val (fOff, fLen) = Tls.findSni(fake + ch.copyOfRange(fake.size, ch.size))!!.let { it[0] to it[1] }
        assertEquals(fakeName, String(fake, fOff, fLen))
        // but a fresh random and session id, so it isn't a copy of the real hello
        assertTrue(!ch.copyOfRange(11, 43).contentEquals(fake.copyOfRange(11, 43)))
        assertTrue(!ch.copyOfRange(44, 76).contentEquals(fake.copyOfRange(44, 76)))
        assertArrayEquals(ch.copyOfRange(76, off), fake.copyOfRange(76, off))
        assertArrayEquals(ch, join(segs))

        val log = ArrayList<String>()
        val wire = object : Wire {
            override fun send(b: ByteArray) { log += "send${b.size}" }
            override fun sendWithOob(b: ByteArray) {}
            override fun sendFake(real: ByteArray, fake: ByteArray, ttl: Int, defTtl: Int, md5: Boolean) { log += "fake${real.size}ttl$ttl/$defTtl" + if (md5) "md5" else "" }
            override fun setTtl(ttl: Int) {}
            override fun defaultTtl() = 64
        }
        Sender.send(segs, wire, s)
        assertEquals(listOf("fake${off + len + 1}ttl8/64", "send${ch.size - off - len - 1}"), log)
    }

    /** Parses consecutive TLS records; returns (version, body) pairs and the joined handshake bytes. */
    private fun records(b: ByteArray): Pair<List<Pair<Int, ByteArray>>, ByteArray> {
        val recs = ArrayList<Pair<Int, ByteArray>>()
        var i = 0
        while (i + 5 <= b.size) {
            assertEquals(0x16, b[i].toInt())
            val ver = ((b[i + 1].toInt() and 0xff) shl 8) or (b[i + 2].toInt() and 0xff)
            val len = ((b[i + 3].toInt() and 0xff) shl 8) or (b[i + 4].toInt() and 0xff)
            recs += ver to b.copyOfRange(i + 5, i + 5 + len)
            i += 5 + len
        }
        assertEquals("records must cover the whole hello", b.size, i)
        return recs to recs.fold(ByteArray(0)) { a, r -> a + r.second }
    }

    @Test fun nameSpreadOverThreeRecords() {
        val ch = clientHello("blocked.example")
        val (off, len) = Tls.findSni(ch)!!.let { it[0] to it[1] }
        val s = Presets.byId("tlsrec-multi")!!.strategy
        val (recs, handshake) = records(join(Planner.plan(ch, s)))
        assertEquals(4, recs.size)
        assertArrayEquals(ch.copyOfRange(5, ch.size), handshake) // same handshake, only re-framed
        assertEquals(listOf(off + 1 - 5, len / 2 - 1, len - len / 2), recs.take(3).map { it.second.size }.let {
            listOf(it[0], it[1], it[2])
        })
        assertTrue(recs.all { it.first == 0x0301 })
    }

    @Test fun tls13LabelOnlyChangesRecordVersion() {
        val ch = clientHello("blocked.example")
        val out = join(Planner.plan(ch, Presets.byId("tls13")!!.strategy))
        assertEquals(ch.size, out.size)
        assertEquals(0x03, out[1].toInt()); assertEquals(0x04, out[2].toInt())
        assertArrayEquals(ch.copyOfRange(3, ch.size), out.copyOfRange(3, out.size))
    }

    @Test fun recordAndPacketSplitLineUp() {
        val ch = clientHello("blocked.example")
        val off = Tls.findSni(ch)!![0]
        val segs = Planner.plan(ch, Presets.byId("tlsrec-tcp")!!.strategy)
        assertEquals(2, segs.size)
        // first packet is exactly the first record; the second packet starts with a record header
        assertEquals(off + 1, segs[0].data.size)
        assertEquals(0x16, segs[1].data[0].toInt())
        assertEquals(0x04, segs[1].data[2].toInt())
        val (recs, handshake) = records(join(segs))
        assertEquals(2, recs.size)
        assertArrayEquals(ch.copyOfRange(5, ch.size), handshake)
    }

    @Test fun fakeAndRecordsStayAlignedAcrossManySplits() {
        val ch = clientHello("blocked.example")
        val s = Strategy(listOf(Cut(Method.FAKE, Pos(1, Anchor.HOST_END))),
            tlsRecs = listOf(Pos(1, Anchor.HOST), Pos(0, Anchor.HOST_MID)), rv13 = true)
        val segs = Planner.plan(ch, s)
        assertEquals(segs[0].data.size, segs[0].fake!!.size)
        val (recs, handshake) = records(join(segs))
        assertEquals(3, recs.size)
        assertArrayEquals(ch.copyOfRange(5, ch.size), handshake)
        // the decoy frames the same way, so the filter sees a consistent (harmless) hello
        assertArrayEquals(segs[0].data.copyOfRange(0, 5), segs[0].fake!!.copyOfRange(0, 5))
    }

    @Test fun everyPresetKeepsTheHandshakeIntact() {
        for (sniLast in listOf(false, true)) for (p in Presets.all) {
            val ch = clientHello("www.blocked-site.example", sniLast)
            val out = join(Planner.plan(ch, p.strategy))
            assertArrayEquals(p.id, ch.copyOfRange(5, ch.size), records(out).second)
        }
    }

    @Test fun autoDecoyRangeFollowsDistance() {
        assertEquals(8, Hops.decoyTtl(10)) // the classic value for a typical nearby server
        assertEquals(12, Hops.decoyTtl(28)) // far servers: capped, the filter is near the user
        assertEquals(4, Hops.decoyTtl(6)) // a cache inside the ISP: stays well short of it
        assertNull(Hops.decoyTtl(3)) // too close for any decoy
        val auto = Presets.byId("fake")!!.strategy
        assertTrue(auto.needsDistance)
        assertEquals(8, auto.forServer(10).fakeTtl)
        assertEquals(Hops.FALLBACK_TTL, auto.forServer(null).fakeTtl)
        val close = auto.forServer(3)
        assertTrue("too close: decoy becomes a plain split", close.cuts.none { it.method == Method.FAKE })
        assertEquals(auto, Strategy.decode(auto.encode()))
        assertEquals(Presets.byId("fake-far")!!.strategy, Presets.byId("fake-far")!!.strategy.forServer(3)) // fixed stays fixed
    }

    @Test fun newFieldsRoundTrip() {
        val s = Strategy(tlsRecs = listOf(Pos(1, Anchor.HOST), Pos(0, Anchor.HOST_MID)), rv13 = true)
        assertEquals(s, Strategy.decode(s.encode()))
        assertEquals(listOf(Pos(1, Anchor.HOST)), Strategy.decode("tlsrec=HOST+1").tlsRecs) // old saved format
    }

    @Test fun decoyNamesAreRealAndExactLength() {
        for (len in 6..253) {
            val n = Decoy.nameOfLength(len)!!
            assertEquals(n, len, n.length)
            assertTrue(n, n.split('.').all { it.length in 1..63 })
        }
        assertEquals("www.google.com", Decoy.nameOfLength("www.youtube.co".length))
        assertEquals("www.microsoft.com", Decoy.nameOfLength(17))
        assertNull(Decoy.nameOfLength(5)) // e.g. "x.com": falls back to scrambling
    }

    @Test fun httpDecoyGetsHarmlessHost() {
        val req = "GET / HTTP/1.1\r\nHost: www.blocked.com\r\n\r\n".toByteArray()
        val s = Strategy(listOf(Cut(Method.FAKE, Pos(1, Anchor.HOST_END))))
        val seg = Planner.plan(req, s)[0]
        val fake = String(seg.fake!!)
        assertTrue(fake, Regex("Host: [a-z]\\.microsoft\\.com").containsMatchIn(fake))
        assertEquals(seg.data.size, seg.fake!!.size)
    }

    @Test fun md5RoundTripsAndReachesTheWire() {
        val s = Strategy(listOf(Cut(Method.FAKE, Pos(1, Anchor.HOST_END))), fakeTtl = 64, md5 = true)
        assertEquals(s, Strategy.decode(s.encode()))
        val log = ArrayList<String>()
        val wire = object : Wire {
            override fun send(b: ByteArray) {}
            override fun sendWithOob(b: ByteArray) {}
            override fun sendFake(real: ByteArray, fake: ByteArray, ttl: Int, defTtl: Int, md5: Boolean) { log += "ttl$ttl md5=$md5" }
            override fun setTtl(ttl: Int) {}
            override fun defaultTtl() = 64
        }
        Sender.send(Planner.plan(clientHello("blocked.example"), s), wire, s)
        assertEquals(listOf("ttl64 md5=true"), log)
    }

    @Test fun fakeStillHappensWhenNameIsLast() {
        val ch = clientHello("blocked.example", sniLast = true)
        val segs = Planner.plan(ch, Presets.byId("fake")!!.strategy)
        assertEquals(2, segs.size)
        assertEquals(ch.size - 1, segs[0].data.size)
        assertEquals(Method.FAKE, segs[0].method)
    }

    @Test fun fakeWithRecordSplitStaysAligned() {
        val ch = clientHello("blocked.example")
        val segs = Planner.plan(ch, Presets.byId("fake-mixed")!!.strategy)
        assertEquals(segs[0].data.size, segs[0].fake!!.size)
        assertEquals(ch.size + 5, join(segs).size)
    }

    @Test fun dnsAnswerParsing() {
        val q = DnsResolver.buildQuery("a.example", 1)
        // answer: header (1 question, 1 answer) + question + RR with a name pointer to offset 12
        val resp = q.copyOf().also { it[2] = 0x81.toByte(); it[3] = 0x80.toByte(); it[7] = 1 } +
            byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184.toByte(), 216.toByte(), 34)
        assertEquals(listOf("93.184.216.34"), DnsResolver.parseAddresses(resp).map { it.hostAddress })
    }
}
