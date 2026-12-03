package com.unfilter.app.core

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.FileDescriptor
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Measures how many router hops away a server is, without root: it starts one TCP connection per TTL
 * (1..[MAX]) at the same time. A SYN whose TTL is too small dies on the way, so only connections with
 * TTL >= distance get an answer; the smallest TTL that connects is the distance.
 *
 * Used to pick the decoy TTL per server ("auto range"): just short of the server, so the decoy passes
 * every filter on the way but never reaches the site. ByeDPI needs this set by hand; zapret's autottl
 * needs root to read packet TTLs.
 */
object Hops {
    private const val MAX = 32
    private const val CACHE_MS = 30 * 60_000L
    private class Entry(val hops: Int, val at: Long)
    private val cache = ConcurrentHashMap<InetAddress, Entry>()

    private val inFlight = ConcurrentHashMap<InetAddress, java.util.concurrent.CompletableFuture<Int?>>()

    /**
     * Cached distance, measuring if needed (connections to the same server share one measurement);
     * null if it couldn't be measured.
     */
    fun distance(addr: InetAddress, port: Int, timeoutMs: Int = 2500): Int? {
        cache[addr]?.takeIf { System.currentTimeMillis() - it.at < CACHE_MS }?.let { return it.hops }
        val mine = java.util.concurrent.CompletableFuture<Int?>()
        val running = inFlight.putIfAbsent(addr, mine)
        if (running != null) return runCatching { running.get(timeoutMs + 1000L, java.util.concurrent.TimeUnit.MILLISECONDS) }.getOrNull()
        try {
            val d = measure(addr, port, timeoutMs)
            if (d != null) cache[addr] = Entry(d, System.currentTimeMillis())
            mine.complete(d)
            return d
        } catch (e: Throwable) {
            mine.complete(null)
            throw e
        } finally {
            inFlight.remove(addr, mine)
        }
    }

    /**
     * Decoy TTL for a server [hops] away. Filters sit near the user (ISP or national gateway), so the
     * decoy doesn't need to travel far; it must not get near the server, where route length varies by a
     * hop or two and stateful load balancers sit. So: two hops short of the server, at most 12. Null when
     * the server is so close (<= 3 hops, e.g. a cache inside the ISP) that no decoy is safe.
     */
    fun decoyTtl(hops: Int): Int? = (hops - 2).coerceAtMost(MAX_DECOY_TTL).takeIf { it >= 2 }

    /** Used when the distance can't be measured. */
    const val FALLBACK_TTL = 8
    private const val MAX_DECOY_TTL = 12

    fun measure(addr: InetAddress, port: Int, timeoutMs: Int): Int? {
        val v4 = addr is Inet4Address
        val fds = arrayOfNulls<FileDescriptor>(MAX)
        try {
            for (i in 0 until MAX) {
                val fd = Os.socket(if (v4) OsConstants.AF_INET else OsConstants.AF_INET6, OsConstants.SOCK_STREAM, 0)
                fds[i] = fd
                if (v4) Os.setsockoptInt(fd, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, i + 1)
                else Os.setsockoptInt(fd, OsConstants.IPPROTO_IPV6, OsConstants.IPV6_UNICAST_HOPS, i + 1)
                Os.fcntlInt(fd, OsConstants.F_SETFL, Os.fcntlInt(fd, OsConstants.F_GETFL, 0) or OsConstants.O_NONBLOCK)
                try {
                    Os.connect(fd, addr, port)
                } catch (e: ErrnoException) {
                    if (e.errno != OsConstants.EINPROGRESS) return null
                }
            }
            // The first answers come back after one round trip; every TTL >= distance answers at about the
            // same time, so wait a little past the first answer before reading the result
            val start = System.currentTimeMillis()
            var firstAt = -1L
            var best = Int.MAX_VALUE
            val connected = BooleanArray(MAX)
            while (true) {
                val now = System.currentTimeMillis()
                val deadline = if (firstAt < 0) start + timeoutMs else firstAt + maxOf(80L, (firstAt - start) / 2)
                if (now >= deadline) break
                val polls = (0 until MAX).filter { !connected[it] }.map { i ->
                    StructPollfd().apply { fd = fds[i]; events = OsConstants.POLLOUT.toShort(); userData = i }
                }.toTypedArray()
                if (polls.isEmpty()) break
                if (Os.poll(polls, (deadline - now).toInt()) <= 0) continue
                for (p in polls) {
                    val r = p.revents.toInt()
                    if (r == 0) continue
                    val i = p.userData as Int
                    connected[i] = true // stop polling it either way
                    val ok = r and OsConstants.POLLOUT != 0 && r and (OsConstants.POLLERR or OsConstants.POLLHUP) == 0
                    if (ok) {
                        best = minOf(best, i + 1)
                        if (firstAt < 0) firstAt = System.currentTimeMillis()
                    }
                }
            }
            return best.takeIf { it <= MAX }
        } catch (e: ErrnoException) {
            return null
        } finally {
            fds.forEach { fd -> fd?.let { runCatching { Os.close(it) } } }
        }
    }
}
