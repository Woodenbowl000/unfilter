package com.unfilter.app.core

/** Our own small native helper (app/src/main/jni/unfilter/fake.c). */
object Native {
    init {
        System.loadLibrary("unfilter")
    }

    /**
     * Returns bytes sent, or -errno (nothing sent). [fake] and [real] must be the same length. With [md5]
     * the decoy carries a TCP MD5 signature option, which makes the server drop it.
     */
    @JvmStatic external fun sendFake(fd: Int, fake: ByteArray, real: ByteArray, ttl: Int, defTtl: Int, md5: Boolean): Int

    /** Whether the kernel supports the MD5 option (needed for decoys that the server drops). */
    @JvmStatic external fun md5Supported(): Boolean

    /** Starts a zero-copy relay engine (one epoll thread). Returns a handle, or 0 on failure. */
    @JvmStatic external fun relayCreate(): Long

    /** Hands a connected pair to the relay, which takes ownership of both descriptors. 0 or -errno. */
    @JvmStatic external fun relayAdd(handle: Long, appFd: Int, serverFd: Int): Int

    /** [bytes app -> server, bytes server -> app, open connections]. */
    @JvmStatic external fun relayStats(handle: Long): LongArray

    /** Closes every connection and stops the thread. */
    @JvmStatic external fun relayDestroy(handle: Long)

    /** The socket's current (default) TTL. */
    @JvmStatic external fun getTtl(fd: Int): Int
}
