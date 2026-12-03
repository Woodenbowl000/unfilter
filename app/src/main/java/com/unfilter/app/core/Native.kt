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

    /** The socket's current (default) TTL. */
    @JvmStatic external fun getTtl(fd: Int): Int
}
