package com.unfilter.app.vpn

/** JNI bridge to hev-socks5-tunnel (TUN packets -> our local SOCKS5 proxy). Names must match hev-jni.c. */
object TProxyService {
    init {
        System.loadLibrary("hev-socks5-tunnel")
    }

    @JvmStatic external fun TProxyStartService(configPath: String, fd: Int): Boolean
    @JvmStatic external fun TProxyStopService(): Boolean
    @JvmStatic external fun TProxyIsRunning(): Boolean

    /** [tx packets, tx bytes, rx packets, rx bytes] since the tunnel started. */
    @JvmStatic external fun TProxyGetStats(): LongArray
}
