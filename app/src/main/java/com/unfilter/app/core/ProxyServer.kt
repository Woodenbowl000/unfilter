package com.unfilter.app.core

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import java.io.Closeable
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Local SOCKS5 proxy on 127.0.0.1. Every new TCP connection's first packet is cut up according to
 * [strategy]; after that bytes are just copied both ways. UDP ASSOCIATE is supported too: DNS (port 53)
 * is answered through [dns] (encrypted), QUIC (UDP 443) can be dropped so browsers fall back to TCP,
 * where the tricks work.
 *
 * The app's own sockets bypass the VPN (the service excludes our package), so outgoing connections
 * here go straight to the real network.
 */
class ProxyServer(
    @Volatile var strategy: Strategy,
    private val dns: DnsResolver,
    /** Auto mode: methods to fall back on when a site doesn't answer properly. Empty = off. */
    @Volatile var fallbacks: List<Strategy> = emptyList(),
    private val blockQuic: Boolean = true,
    private val auth: Pair<String, String>? = null,
    /** Addresses that only exist inside the tunnel (the virtual DNS server); TCP to them is refused at once. */
    private val virtual: Set<InetAddress> = emptySet(),
    /** Diagnostics sink (debug builds log to logcat). */
    private val log: (String) -> Unit = {},
    /** 0 = any free port. */
    listenPort: Int = 0,
    /** Ports whose connections auto mode may retry (the app always speaks first on these). */
    private val autoPorts: Set<Int> = setOf(80, 443),
    /** How long auto mode waits for the server's first answer before trying the next method. */
    private val autoTimeoutMs: Int = 4000,
) : Closeable {
    private val server = ServerSocket(listenPort, 256, InetAddress.getByName("127.0.0.1"))
    /** Bytes app -> internet and internet -> app over TCP. */
    val sent = AtomicLong()
    val received = AtomicLong()
    val port: Int get() = server.localPort

    // Relay threads only copy buffers: a small stack keeps hundreds of open connections cheap
    private val pool = Executors.newCachedThreadPool { r -> Thread(null, r, "unfilter-io", 256 * 1024).apply { isDaemon = true } }
    private val live = ConcurrentHashMap.newKeySet<Closeable>()
    @Volatile private var closed = false

    fun start(): ProxyServer {
        pool.execute {
            while (!closed) {
                val c = try {
                    server.accept()
                } catch (e: IOException) {
                    if (closed) break else continue
                }
                pool.execute { handle(c) }
            }
        }
        return this
    }

    override fun close() {
        closed = true
        runCatching { server.close() }
        live.forEach { runCatching { it.close() } }
        live.clear()
        pool.shutdownNow()
    }

    private fun <T : Closeable> track(c: T): T = c.also { live += it }
    private fun release(c: Closeable) {
        live -= c
        runCatching { c.close() }
    }

    private fun handle(client: Socket) {
        track(client)
        try {
            client.tcpNoDelay = true
            client.soTimeout = 20_000
            val inp = DataInputStream(client.getInputStream())
            val out = client.getOutputStream()

            if (inp.read() != 5) return
            val methods = ByteArray(inp.readUnsignedByte()).also { inp.readFully(it) }
            if (auth != null) {
                if (2.toByte() !in methods) { out.write(byteArrayOf(5, 0xff.toByte())); return }
                out.write(byteArrayOf(5, 2))
                inp.read() // sub-negotiation version
                val u = String(ByteArray(inp.readUnsignedByte()).also { inp.readFully(it) })
                val p = String(ByteArray(inp.readUnsignedByte()).also { inp.readFully(it) })
                val ok = u == auth.first && p == auth.second
                out.write(byteArrayOf(1, if (ok) 0 else 1))
                if (!ok) return
            } else {
                if (0.toByte() !in methods) { out.write(byteArrayOf(5, 0xff.toByte())); return }
                out.write(byteArrayOf(5, 0))
            }

            val ver = inp.read(); val cmd = inp.read(); inp.read()
            if (ver != 5) { log("bad request version $ver"); return }
            val (name, ip) = readAddress(inp, inp.read())
            val port = inp.readUnsignedShort()
            log("cmd=$cmd ${name ?: ip?.hostAddress}:$port")
            when (cmd) {
                1 -> connect(client, inp, out, name, ip, port)
                3 -> associate(client, inp, out)
                else -> reply(out, 7)
            }
        } catch (e: Exception) {
            log("session error: $e")
        } finally {
            release(client)
        }
    }

    private fun readAddress(inp: DataInputStream, atyp: Int): Pair<String?, InetAddress?> = when (atyp) {
        1 -> null to InetAddress.getByAddress(ByteArray(4).also { inp.readFully(it) })
        4 -> null to InetAddress.getByAddress(ByteArray(16).also { inp.readFully(it) })
        3 -> String(ByteArray(inp.readUnsignedByte()).also { inp.readFully(it) }, Charsets.ISO_8859_1) to null
        else -> throw IOException("bad address type $atyp")
    }

    private fun reply(out: OutputStream, rep: Int, addr: InetAddress? = null, port: Int = 0) {
        val a = (addr ?: InetAddress.getByAddress(ByteArray(4))).address
        out.write(byteArrayOf(5, rep.toByte(), 0, if (a.size == 4) 1 else 4) + a + byteArrayOf((port shr 8).toByte(), port.toByte()))
        out.flush()
    }

    // ---------------------------------------------------------------- TCP

    private fun connect(client: Socket, inp: InputStream, out: OutputStream, name: String?, ip: InetAddress?, port: Int) {
        val targets = ip?.let { listOf(it) } ?: dns.resolve(name!!)
        if (targets.isEmpty()) { reply(out, 4); return }
        if (targets.first() in virtual) { reply(out, 5); return }

        var remote = open(targets, port)
        if (remote == null) { log("connect failed ${targets.first()}:$port"); reply(out, 5); return }
        try {
            reply(out, 0)
            client.soTimeout = 0
            val fb = fallbacks
            if (fb.isEmpty() || port !in autoPorts) {
                // Server -> app runs from the start, so protocols where the server talks first still work
                val back = startBack(client, remote)
                val first = readFirst(inp, client) ?: return
                sendFirst(remote, first, strategy)
                forward(inp, remote, back)
                return
            }
            val first = readFirst(inp, client) ?: return
            val check = AutoCheck.of(first)
            if (check == null) {
                val back = startBack(client, remote)
                sendFirst(remote, first, strategy)
                forward(inp, remote, back)
                return
            }
            val site = AutoCheck.siteName(first) ?: name ?: targets.first().hostAddress ?: "?"
            remote = sendWithRetries(remote, first, check, site, fb, targets, port, out) ?: return
            forward(inp, remote, startBack(client, remote))
        } catch (e: Exception) {
            log("relay error ${remote?.inetAddress}:$port: $e")
        } finally {
            remote?.let { release(it) }
        }
    }

    private fun open(targets: List<InetAddress>, port: Int): Socket? {
        for (t in targets.take(2)) {
            val s = track(Socket())
            try {
                s.connect(InetSocketAddress(t, port), 10_000)
                s.tcpNoDelay = true
                return s
            } catch (e: IOException) {
                release(s)
            }
        }
        return null
    }

    /**
     * Auto mode: sends the first packet with each method in turn until the server's first answer looks
     * real, then passes that answer to the app. The last method is used without judging, so a site that
     * is simply down behaves exactly as it would without Unfilter.
     */
    private fun sendWithRetries(
        firstSocket: Socket, first: ByteArray, check: AutoCheck, site: String,
        fallbacks: List<Strategy>, targets: List<InetAddress>, port: Int, appOut: OutputStream,
    ): Socket? {
        val preferred = strategy
        val order = AutoMemory.order(site, preferred, fallbacks, MAX_TRIES)
        var s: Socket? = firstSocket
        for ((i, st) in order.withIndex()) {
            val sock = s ?: open(targets, port) ?: return null
            s = null
            val buf = ByteArray(16 * 1024)
            var n = 0
            val why = try {
                sendFirst(sock, first, st)
                if (i == order.lastIndex) {
                    if (i > 0) { log("auto: $site, trying last method ${st.describe()}"); AutoMemory.forget(site) }
                    return sock
                }
                sock.soTimeout = autoTimeoutMs
                n = try { sock.getInputStream().read(buf) } catch (_: SocketTimeoutException) { -2 }
                if (n == -2) "no answer" else check.problem(buf, n)
            } catch (e: Exception) { // reset by the filter, or the trick itself failed
                e.toString()
            }
            if (why == null) {
                sock.soTimeout = 0
                appOut.write(buf, 0, n)
                received.addAndGet(n.toLong())
                if (st == preferred) AutoMemory.forget(site) else AutoMemory.remember(site, st)
                if (i > 0) log("auto: $site works with ${st.describe()}")
                return sock
            }
            log("auto: $site blocked with ${st.describe()} ($why)")
            release(sock)
        }
        return null
    }

    private fun startBack(client: Socket, remote: Socket) = pool.submit {
        try {
            pipe(remote.getInputStream(), client.getOutputStream(), received)
            runCatching { client.shutdownOutput() }
        } catch (_: IOException) {
            runCatching { client.close() }
            runCatching { remote.close() }
        }
    }

    private fun forward(inp: InputStream, remote: Socket, back: java.util.concurrent.Future<*>) {
        pipe(inp, remote.getOutputStream(), sent)
        runCatching { remote.shutdownOutput() }
        runCatching { back.get(5, TimeUnit.MINUTES) }
    }

    /** Reads the app's first chunk; for TLS, waits briefly for the whole ClientHello record. */
    private fun readFirst(inp: InputStream, client: Socket): ByteArray? {
        val buf = ByteArray(16384 + 5)
        var n = inp.read(buf)
        if (n <= 0) return null
        if (Tls.isClientHello(buf, n)) {
            val need = minOf(Tls.recordSize(buf), buf.size)
            if (n < need) {
                client.soTimeout = 500
                try {
                    while (n < need) {
                        val r = inp.read(buf, n, need - n)
                        if (r <= 0) break
                        n += r
                    }
                } catch (_: SocketTimeoutException) {
                }
                client.soTimeout = 0
            }
        }
        return buf.copyOf(n)
    }

    private fun sendFirst(remote: Socket, first: ByteArray, st: Strategy) {
        sent.addAndGet(first.size.toLong())
        val s = if (!st.needsDistance) st else {
            val hops = Hops.distance(remote.inetAddress, remote.port)
            st.forServer(hops).also { log("decoy range for ${remote.inetAddress.hostAddress}: ${hops ?: "?"} hops -> ttl ${it.fakeTtl}${if (it.cuts.none { c -> c.method == Method.FAKE }) " (too close, split instead)" else ""}") }
        }
        val segs = Planner.plan(first, s)
        if (segs.size == 1 && segs[0].method == null) {
            remote.getOutputStream().write(segs[0].data)
        } else {
            SocketWire(remote).use { Sender.send(segs, it, s) }
        }
    }

    private fun pipe(from: InputStream, to: OutputStream, counter: AtomicLong) {
        val buf = ByteArray(32 * 1024)
        while (true) {
            val n = from.read(buf)
            if (n < 0) return
            to.write(buf, 0, n)
            counter.addAndGet(n.toLong())
        }
    }

    private companion object {
        /** Methods auto mode tries per connection before giving up. */
        const val MAX_TRIES = 6
    }

    // ---------------------------------------------------------------- UDP

    private fun associate(client: Socket, inp: InputStream, out: OutputStream) {
        val local = InetAddress.getByName("127.0.0.1")
        val relay = track(DatagramSocket(0, local))
        val ext = track(DatagramSocket())
        val peer = AtomicReference<SocketAddress?>(null)
        try {
            reply(out, 0, local, relay.localPort)
            pool.execute { udpOut(relay, ext, peer) }
            pool.execute { udpIn(relay, ext, peer) }
            client.soTimeout = 0
            while (inp.read() >= 0) { /* the association lives as long as this TCP connection */ }
        } catch (_: IOException) {
        } finally {
            release(relay)
            release(ext)
        }
    }

    /** App -> internet. Datagram: RSV(2) FRAG(1) ATYP(1) ADDR PORT(2) DATA. */
    private fun udpOut(relay: DatagramSocket, ext: DatagramSocket, peer: AtomicReference<SocketAddress?>) {
        val buf = ByteArray(65535)
        val p = DatagramPacket(buf, buf.size)
        try {
            while (true) {
                p.setData(buf)
                relay.receive(p)
                peer.set(p.socketAddress)
                val n = p.length
                if (n < 10 || buf[2] != 0.toByte()) continue // fragments aren't used by anyone in practice
                var off = 4
                val addr: InetAddress? = when (buf[3].toInt()) {
                    1 -> InetAddress.getByAddress(buf.copyOfRange(4, 8)).also { off = 8 }
                    4 -> InetAddress.getByAddress(buf.copyOfRange(4, 20)).also { off = 20 }
                    3 -> {
                        val len = buf[4].toInt() and 0xff
                        val name = String(buf, 5, len, Charsets.ISO_8859_1)
                        off = 5 + len
                        dns.resolve(name).firstOrNull()
                    }
                    else -> null
                }
                if (off + 2 > n) continue
                val port = ((buf[off].toInt() and 0xff) shl 8) or (buf[off + 1].toInt() and 0xff)
                off += 2
                val header = buf.copyOf(off)
                val data = buf.copyOfRange(off, n)

                if (port == 53) {
                    val to = p.socketAddress
                    pool.execute {
                        val answer = dns.query(data) ?: return@execute
                        runCatching { relay.send(DatagramPacket(header + answer, header.size + answer.size, to)) }
                    }
                    continue
                }
                if (blockQuic && port == 443) continue
                if (addr == null || addr in virtual) continue
                runCatching { ext.send(DatagramPacket(data, data.size, InetSocketAddress(addr, port))) }
            }
        } catch (_: IOException) {
        }
    }

    /** Internet -> app. */
    private fun udpIn(relay: DatagramSocket, ext: DatagramSocket, peer: AtomicReference<SocketAddress?>) {
        val buf = ByteArray(65535)
        val p = DatagramPacket(buf, buf.size)
        try {
            while (true) {
                p.setData(buf)
                ext.receive(p)
                val to = peer.get() ?: continue
                val a = p.address.address
                val header = byteArrayOf(0, 0, 0, if (p.address is Inet4Address) 1 else 4) + a +
                    byteArrayOf((p.port shr 8).toByte(), p.port.toByte())
                val pkt = header + buf.copyOf(p.length)
                relay.send(DatagramPacket(pkt, pkt.size, to))
            }
        } catch (_: IOException) {
        }
    }
}

/**
 * Raw socket access for the tricks: per-send TTL and MSG_OOB. Works on a dup of the Java socket's
 * descriptor (same kernel socket), so the JVM socket stays usable afterwards.
 */
class SocketWire(socket: Socket) : Wire, Closeable {
    private val pfd = ParcelFileDescriptor.fromSocket(socket)
    private val fd = pfd.fileDescriptor

    override fun send(b: ByteArray) {
        var off = 0
        while (off < b.size) off += Os.sendto(fd, b, off, b.size - off, 0, null, 0)
    }

    override fun sendWithOob(b: ByteArray) {
        val withByte = b + byteArrayOf('a'.code.toByte())
        val n = Os.sendto(fd, withByte, 0, withByte.size, OsConstants.MSG_OOB, null, 0)
        if (n < withByte.size) send(withByte.copyOfRange(n, withByte.size))
    }

    override fun setTtl(ttl: Int) {
        // Java sockets are dual-stack IPv6 sockets; IPv4 peers use the IPv4 option, IPv6 peers the IPv6 one
        runCatching { Os.setsockoptInt(fd, IPPROTO_IP, IP_TTL, ttl) }
        runCatching { Os.setsockoptInt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, ttl) }
    }

    override fun sendFake(real: ByteArray, fake: ByteArray, ttl: Int, defTtl: Int, md5: Boolean) {
        val n = Native.sendFake(pfd.fd, fake, real, ttl, defTtl, md5)
        when {
            n < 0 -> { setTtl(defTtl); send(real) } // kernel refused splice: degrade to a plain send
            n < real.size -> send(real.copyOfRange(n, real.size))
        }
    }

    override fun defaultTtl(): Int = Native.getTtl(pfd.fd)

    override fun close() = pfd.close()

    private companion object {
        const val IPPROTO_IP = 0
        const val IP_TTL = 2
        const val IPPROTO_IPV6 = 41
        const val IPV6_UNICAST_HOPS = 16
    }
}
