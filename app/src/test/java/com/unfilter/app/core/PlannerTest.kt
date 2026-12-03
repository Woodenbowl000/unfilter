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
        val out = join(Planner.plan(ch, Strategy(tlsRec = Pos(1, Anchor.HOST))))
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
        val s = Strategy(listOf(Cut(Method.SPLIT, Pos(4, Anchor.HOST))), tlsRec = Pos(1, Anchor.HOST))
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
            override fun sendFake(real: ByteArray, fake: ByteArray, ttl: Int, defTtl: Int) { log += "fake${real.size}ttl$ttl" }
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
        assertEquals('.', fakeName[7]) // dots kept, so it still looks like a domain
        // everything except the name is identical, so the decoy is a valid-looking hello
        assertArrayEquals(ch.copyOfRange(0, off), fake.copyOfRange(0, off))
        assertArrayEquals(ch, join(segs))

        val log = ArrayList<String>()
        val wire = object : Wire {
            override fun send(b: ByteArray) { log += "send${b.size}" }
            override fun sendWithOob(b: ByteArray) {}
            override fun sendFake(real: ByteArray, fake: ByteArray, ttl: Int, defTtl: Int) { log += "fake${real.size}ttl$ttl/$defTtl" }
            override fun setTtl(ttl: Int) {}
            override fun defaultTtl() = 64
        }
        Sender.send(segs, wire, s)
        assertEquals(listOf("fake${off + len + 1}ttl8/64", "send${ch.size - off - len - 1}"), log)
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
