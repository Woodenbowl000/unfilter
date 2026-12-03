package com.unfilter.app.core

/** Our own small native helper (app/src/main/jni/unfilter/fake.c). */
object Native {
    init {
        System.loadLibrary("unfilter")
    }

    /** Returns bytes sent, or -errno. [fake] and [real] must be the same length. */
    @JvmStatic external fun sendFake(fd: Int, fake: ByteArray, real: ByteArray, ttl: Int, defTtl: Int): Int

    /** The socket's current (default) TTL. */
    @JvmStatic external fun getTtl(fd: Int): Int
}
