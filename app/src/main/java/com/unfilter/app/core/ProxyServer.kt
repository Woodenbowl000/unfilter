package com.unfilter.app.core

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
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
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.ConcurrentLinkedQueue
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
    /** The user's per-site choices; a pinned site always uses its method and skips auto mode. */
    @Volatile var rules: SiteRules = SiteRules.NONE,
    private val blockQuic: Boolean = true,
    private val auth: Pair<String, String>? = null,
    /** Addresses that only exist inside the tunnel (the virtual DNS server); TCP to them is refused at once. */
    private val virtual: Set<InetAddress> = emptySet(),
    /** Diagnostics sink (debug builds log to logcat). */
    log: ((String) -> Unit)? = null,
    /** 0 = any free port. */
    listenPort: Int = 0,
    /** Ports where the app always speaks first (HTTP, HTTPS): auto mode may retry them, and no check is needed. */
    private val autoPorts: Set<Int> = setOf(80, 443),
    /** How long auto mode waits for the server's first answer before trying the next method. */
    private val autoTimeoutMs: Int = 4000,
    /** Use the native zero-copy relay after the first packet (falls back to Java threads if unavailable). */
    nativeRelay: Boolean = true,
    /** A UDP association with no datagrams for this long is closed (the tunnel opens a new one if needed). */
    private val udpIdleMs: Long = 60_000,
) : Closeable {
    private val logger = log
    /** Messages are only built when someone listens (debug builds). */
    private inline fun log(msg: () -> String) { logger?.invoke(msg()) }

    private val server = ServerSocket(listenPort, 256, InetAddress.getByName("127.0.0.1"))
    /** Bytes moved by the Java side (first packets, auto checks, Java relay). */
    private val sent = AtomicLong()
    private val received = AtomicLong()
    val port: Int get() = server.localPort

    /**
     * After the first packet, connections are handed to the native relay (relay.c): one epoll thread moves
     * the bytes with splice(), inside the kernel. 0 = unavailable (JVM tests), then Java threads relay.
     */
    private val relay: Long = if (nativeRelay) runCatching { Native.relayCreate() }.getOrDefault(0L) else 0L
    private val relayLock = Any()
    private var relayAlive = relay != 0L

    private fun relayStats(): LongArray? = synchronized(relayLock) { if (relayAlive) Native.relayStats(relay) else null }

    /** Bytes app -> internet over TCP. */
    fun sentBytes(): Long = sent.get() + (relayStats()?.get(0) ?: 0L)
    /** Bytes internet -> app over TCP. */
    fun receivedBytes(): Long = received.get() + (relayStats()?.get(1) ?: 0L)
    /** Connections currently in the native relay. */
    fun relayedConnections(): Long = relayStats()?.get(2) ?: 0L

    // Threads handle a connection's start (handshake, first packet, auto checks) and then return; idle ones
    // exit after 10 s. A small stack keeps bursts cheap.
    private val pool = java.util.concurrent.ThreadPoolExecutor(
        0, Int.MAX_VALUE, 10, TimeUnit.SECONDS, java.util.concurrent.SynchronousQueue(),
    ) { r -> Thread(null, r, "unfilter-io", 256 * 1024).apply { isDaemon = true } }
    private val live = ConcurrentHashMap.newKeySet<Closeable>()
    @Volatile private var closed = false

    fun start(): ProxyServer {
        pool.execute(::acceptOne)
        return this
    }

    /**
     * Leader/follower: the thread that accepts a connection handles it itself, after passing the
     * accepting role to another pool thread. No thread hand-off sits between accept and the handshake.
     */
    private fun acceptOne() {
        val c = try {
            server.accept()
        } catch (e: IOException) {
            if (!closed) pool.execute(::acceptOne)
            return
        }
        if (!closed) pool.execute(::acceptOne)
        handle(c)
    }

    override fun close() {
        closed = true
        runCatching { server.close() }
        live.forEach { runCatching { it.close() } }
        live.clear()
        pool.shutdownNow()
        udp.shutdown()
        synchronized(relayLock) {
            if (relayAlive) {
                relayAlive = false
                Native.relayDestroy(relay)
            }
        }
    }

    /**
     * Gives both sockets to the native relay. The relay gets its own copies of the descriptors, so the
     * Java sockets are closed as usual by the caller. False if the relay can't take it (then the caller
     * relays in Java; the Java sockets are untouched).
     */
    private fun handOff(client: Socket, remote: Socket): Boolean {
        if (relay == 0L) return false
        val a = ParcelFileDescriptor.fromSocket(client)
        val b = try {
            ParcelFileDescriptor.fromSocket(remote)
        } catch (e: Exception) {
            a.close(); return false
        }
        val r = synchronized(relayLock) {
            if (!relayAlive) { a.close(); b.close(); return true } // shutting down: just let it close
            Native.relayAdd(relay, a.detachFd(), b.detachFd())
        }
        if (r != 0) log { "relay refused a connection ($r), using Java" }
        return r == 0
    }

    /**
     * Waits until one side sends something. True: the app spoke first (normal: it sends a hello or a
     * request). False: the server spoke first (mail, SSH...), so there is no first packet to reshape.
     * Null: the app went away, or the proxy is shutting down.
     */
    private fun appSpeaksFirst(client: Socket, remote: Socket): Boolean? {
        val a = ParcelFileDescriptor.fromSocket(client)
        val b = ParcelFileDescriptor.fromSocket(remote)
        try {
            val fds = arrayOf(
                StructPollfd().apply { fd = a.fileDescriptor; events = OsConstants.POLLIN.toShort() },
                StructPollfd().apply { fd = b.fileDescriptor; events = OsConstants.POLLIN.toShort() },
            )
            while (!closed) {
                val n = try {
                    Os.poll(fds, 1000)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EINTR) continue else throw e
                }
                if (n <= 0) continue
                val ra = fds[0].revents.toInt()
                if (ra and OsConstants.POLLIN != 0) return true // data (or EOF, which readFirst handles)
                if (fds[1].revents.toInt() != 0) return false
                if (ra != 0) return null
            }
            return null
        } finally {
            a.close(); b.close()
        }
    }

    /** Relays the rest of the connection: natively if possible, else with two Java threads. */
    private fun relayRest(client: Socket, inp: InputStream, remote: Socket) {
        if (!handOff(client, remote)) forward(inp, remote, startBack(client, remote))
    }

    private fun <T : Closeable> track(c: T): T = c.also { live += it }
    private fun release(c: Closeable) {
        live -= c
        runCatching { c.close() }
    }

    private fun handle(client: Socket) {
        track(client)
        var kept = false // a UDP association owns the control connection from then on
        try {
            client.tcpNoDelay = true
            client.soTimeout = 20_000
            val inp = DataInputStream(client.getInputStream())
            val out = client.getOutputStream()

            val greeting = ByteArray(2).also { inp.readFully(it) }
            if (greeting[0] != 5.toByte()) return
            val methods = ByteArray(greeting[1].toInt() and 0xff).also { inp.readFully(it) }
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

            val head = ByteArray(4).also { inp.readFully(it) } // VER CMD RSV ATYP
            if (head[0] != 5.toByte()) { log { "bad request version ${head[0]}" }; return }
            val cmd = head[1].toInt()
            val (name, ip, port) = readAddress(inp, head[3].toInt())
            log { "cmd=$cmd ${name ?: ip?.hostAddress}:$port" }
            when (cmd) {
                1 -> connect(client, inp, out, name, ip, port)
                3 -> kept = associate(client, out)
                else -> reply(out, 7)
            }
        } catch (e: Exception) {
            log { "session error: $e" }
        } finally {
            if (!kept) release(client)
        }
    }

    /** Address and port in one or two reads: (name, ip, port). */
    private fun readAddress(inp: DataInputStream, atyp: Int): Triple<String?, InetAddress?, Int> {
        fun port(b: ByteArray, at: Int) = ((b[at].toInt() and 0xff) shl 8) or (b[at + 1].toInt() and 0xff)
        return when (atyp) {
            1 -> ByteArray(6).also { inp.readFully(it) }.let { Triple(null, InetAddress.getByAddress(it.copyOf(4)), port(it, 4)) }
            4 -> ByteArray(18).also { inp.readFully(it) }.let { Triple(null, InetAddress.getByAddress(it.copyOf(16)), port(it, 16)) }
            3 -> {
                val b = ByteArray(inp.readUnsignedByte() + 2).also { inp.readFully(it) }
                Triple(String(b, 0, b.size - 2, Charsets.ISO_8859_1), null, port(b, b.size - 2))
            }
            else -> throw IOException("bad address type $atyp")
        }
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
        if (remote == null) { log { "connect failed ${targets.first()}:$port" }; reply(out, 5); return }
        try {
            reply(out, 0)
            client.soTimeout = 0
            val fb = fallbacks
            val web = port in autoPorts
            if (relay == 0L && !web) {
                // Java relay: server -> app runs from the start, so protocols where the server talks first work
                val back = startBack(client, remote)
                val first = readFirst(inp, client) ?: return
                sendFirst(remote, first, rules.match(AutoCheck.siteName(first) ?: name) ?: strategy)
                forward(inp, remote, back)
                return
            }
            // On web ports the app always speaks first: skip the check (most connections, fastest path)
            when (if (web) true else appSpeaksFirst(client, remote)) {
                null -> return
                false -> { relayRest(client, inp, remote); return } // the server talks first: nothing to reshape
                true -> {}
            }
            val first = readFirst(inp, client) ?: return
            val siteName = AutoCheck.siteName(first) ?: name
            val pinned = rules.match(siteName)
            if (pinned != null) {
                log { "rule: $siteName -> ${pinned.describe()}" }
                sendFirst(remote, first, pinned)
                relayRest(client, inp, remote)
                return
            }
            val check = if (fb.isNotEmpty() && web) AutoCheck.of(first) else null
            if (check == null) {
                sendFirst(remote, first, strategy)
                relayRest(client, inp, remote)
                return
            }
            val site = siteName ?: targets.first().hostAddress ?: "?"
            remote = sendWithRetries(remote, first, check, site, fb, targets, port, out) ?: return
            relayRest(client, inp, remote)
        } catch (e: Exception) {
            log { "relay error ${remote?.inetAddress}:$port: $e" }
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
                    if (i > 0) { log { "auto: $site, trying last method ${st.describe()}" }; AutoMemory.forget(site) }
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
                if (i > 0) log { "auto: $site works with ${st.describe()}" }
                return sock
            }
            log { "auto: $site blocked with ${st.describe()} ($why)" }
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
            st.forServer(hops).also { log { "decoy range for ${remote.inetAddress.hostAddress}: ${hops ?: "?"} hops -> ttl ${it.fakeTtl}${if (it.cuts.none { c -> c.method == Method.FAKE }) " (too close, split instead)" else ""}" } }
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

    private val udp = UdpHub()

    /**
     * Opens a UDP association: a local relay socket the tunnel sends datagrams to, and an outside socket.
     * Both are served by the shared [UdpHub] thread; nothing blocks here. Returns true when the association
     * took over [client] (the control connection), so the caller must not close it.
     */
    private fun associate(client: Socket, out: OutputStream): Boolean {
        val local = InetAddress.getByName("127.0.0.1")
        val relay = DatagramChannel.open()
        val ext = DatagramChannel.open()
        try {
            relay.bind(InetSocketAddress(local, 0)).configureBlocking(false)
            ext.bind(null).configureBlocking(false)
            reply(out, 0, local, (relay.localAddress as InetSocketAddress).port)
            client.soTimeout = 0
        } catch (e: IOException) {
            runCatching { relay.close() }; runCatching { ext.close() }
            return false
        }
        udp.add(Assoc(client, relay, ext))
        return true
    }

    private class Assoc(val control: Socket, val relay: DatagramChannel, val ext: DatagramChannel) {
        /** Where the tunnel's datagrams come from; answers go back there. */
        @Volatile var peer: SocketAddress? = null
        @Volatile var last = System.currentTimeMillis()
    }

    /**
     * Every UDP association on one thread: a selector over all relay and outside sockets. DNS answers
     * (encrypted, may take a moment) and name lookups run on the pool and send from there; DatagramChannel
     * allows a send while another thread receives.
     */
    private inner class UdpHub : Runnable {
        private val selector: Selector = Selector.open()
        private val pending = ConcurrentLinkedQueue<Assoc>()
        private val all = HashSet<Assoc>() // hub thread only
        private val buf: ByteBuffer = ByteBuffer.allocateDirect(65536)
        private var thread: Thread? = null
        @Volatile private var stopped = false

        val count: Int get() = all.size

        @Synchronized fun add(a: Assoc) {
            if (stopped) { closeAssoc(a); return }
            pending.add(a)
            if (thread == null) thread = Thread(null, this, "unfilter-udp", 256 * 1024).apply { isDaemon = true; start() }
            selector.wakeup()
        }

        @Synchronized fun shutdown() {
            stopped = true
            runCatching { selector.wakeup() }
            if (thread == null) {
                pending.forEach { closeAssoc(it) }
                runCatching { selector.close() }
            }
        }

        override fun run() {
            var lastSweep = System.currentTimeMillis()
            try {
                while (!stopped) {
                    selector.select(5000)
                    while (true) {
                        val a = pending.poll() ?: break
                        try {
                            a.relay.register(selector, SelectionKey.OP_READ, a to true)
                            a.ext.register(selector, SelectionKey.OP_READ, a to false)
                            all += a
                        } catch (e: IOException) {
                            closeAssoc(a)
                        }
                    }
                    val keys = selector.selectedKeys().iterator()
                    while (keys.hasNext()) {
                        val k = keys.next(); keys.remove()
                        val (a, fromApp) = k.attachment() as Pair<*, *>; a as Assoc; fromApp as Boolean
                        try {
                            if (fromApp) fromApp(a) else fromNet(a)
                        } catch (e: IOException) {
                            all -= a; closeAssoc(a)
                        }
                    }
                    val now = System.currentTimeMillis()
                    if (now - lastSweep > 5000) {
                        lastSweep = now
                        all.filter { now - it.last > udpIdleMs || it.control.isClosed }.forEach { all -= it; closeAssoc(it) }
                    }
                }
            } catch (e: Exception) {
                log { "udp hub stopped: $e" }
            } finally {
                all.forEach { closeAssoc(it) }
                all.clear()
                while (true) closeAssoc(pending.poll() ?: break)
                runCatching { selector.close() }
            }
        }

        /** App -> internet. Datagram: RSV(2) FRAG(1) ATYP(1) ADDR PORT(2) DATA. */
        private fun fromApp(a: Assoc) {
            while (true) {
                buf.clear()
                val from = a.relay.receive(buf) ?: return
                buf.flip()
                val b = ByteArray(buf.remaining()).also { buf.get(it) }
                a.peer = from
                a.last = System.currentTimeMillis()
                val n = b.size
                if (n < 10 || b[2] != 0.toByte()) continue // fragments aren't used by anyone in practice
                var off: Int
                var name: String? = null
                val addr: InetAddress? = when (b[3].toInt()) {
                    1 -> { off = 8; InetAddress.getByAddress(b.copyOfRange(4, 8)) }
                    4 -> { off = 20; if (n < 22) continue; InetAddress.getByAddress(b.copyOfRange(4, 20)) }
                    3 -> {
                        val len = b[4].toInt() and 0xff
                        off = 5 + len
                        if (off + 2 > n) continue
                        name = String(b, 5, len, Charsets.ISO_8859_1)
                        null
                    }
                    else -> continue
                }
                if (off + 2 > n) continue
                val port = ((b[off].toInt() and 0xff) shl 8) or (b[off + 1].toInt() and 0xff)
                off += 2
                val header = b.copyOf(off)
                val data = b.copyOfRange(off, n)

                when {
                    port == 53 -> pool.execute {
                        val answer = dns.query(data) ?: return@execute
                        runCatching { a.relay.send(ByteBuffer.wrap(header + answer), from) }
                    }
                    blockQuic && port == 443 -> {}
                    name != null -> pool.execute {
                        val ip = dns.resolve(name).firstOrNull() ?: return@execute
                        if (ip !in virtual) runCatching { a.ext.send(ByteBuffer.wrap(data), InetSocketAddress(ip, port)) }
                    }
                    addr == null || addr in virtual -> {}
                    else -> runCatching { a.ext.send(ByteBuffer.wrap(data), InetSocketAddress(addr, port)) }
                }
            }
        }

        /** Internet -> app. */
        private fun fromNet(a: Assoc) {
            while (true) {
                buf.clear()
                val from = a.ext.receive(buf) as InetSocketAddress? ?: return
                buf.flip()
                val to = a.peer ?: continue
                a.last = System.currentTimeMillis()
                val ip = from.address.let { if (it is java.net.Inet6Address && isV4Mapped(it)) InetAddress.getByAddress(it.address.copyOfRange(12, 16)) else it }
                val raw = ip.address
                val header = byteArrayOf(0, 0, 0, if (raw.size == 4) 1 else 4) + raw +
                    byteArrayOf((from.port shr 8).toByte(), from.port.toByte())
                val out = ByteBuffer.allocate(header.size + buf.remaining()).put(header).put(buf)
                out.flip()
                a.relay.send(out, to)
            }
        }

        private fun isV4Mapped(a: java.net.Inet6Address): Boolean {
            val b = a.address
            return (0 until 10).all { b[it] == 0.toByte() } && b[10] == 0xff.toByte() && b[11] == 0xff.toByte()
        }

        private fun closeAssoc(a: Assoc) {
            runCatching { a.relay.close() }
            runCatching { a.ext.close() }
            release(a.control)
        }
    }

    /** Open UDP associations (for tests and diagnostics). */
    fun udpAssociations(): Int = udp.count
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
