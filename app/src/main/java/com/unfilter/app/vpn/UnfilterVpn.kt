package com.unfilter.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.unfilter.app.Mode
import com.unfilter.app.R
import com.unfilter.app.Status
import com.unfilter.app.UnfilterApp
import com.unfilter.app.VpnState
import com.unfilter.app.core.AutoMemory
import com.unfilter.app.core.DnsResolver
import com.unfilter.app.core.ProxyServer
import com.unfilter.app.ui.MainActivity
import java.io.File
import java.net.Inet6Address
import java.net.InetAddress
import java.util.UUID
import java.util.concurrent.Executors

/**
 * Captures the phone's traffic (VpnService), hands the packets to hev-socks5-tunnel, which turns them
 * back into connections to our local [ProxyServer]. Our own app is excluded from the VPN so the
 * proxy's outgoing connections reach the real network.
 */
class UnfilterVpn : VpnService() {
    private val worker = Executors.newSingleThreadExecutor() // start/stop never overlap
    private var tun: ParcelFileDescriptor? = null
    /** Whether the running tunnel carries IPv6 (only when the real network has it). */
    private var tunV6 = false
    private var netWatch: ConnectivityManager.NetworkCallback? = null
    private var proxyOnly = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> worker.execute { stopVpn(); stopSelf() }
            ACTION_RESTART -> worker.execute { stopVpn(); startVpn() }
            // ACTION_START, or the system starting us for "Always-on VPN"
            else -> {
                showNotification()
                worker.execute { startVpn() }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() { // another VPN took over, or the user turned us off in system settings
        worker.execute { stopVpn(); stopSelf() }
    }

    override fun onDestroy() {
        worker.execute { stopVpn() }
        worker.shutdown()
        super.onDestroy()
    }

    private fun startVpn() {
        if (tun != null || proxyOnly) return
        VpnState.error.value = null
        VpnState.status.value = Status.CONNECTING
        showNotification()
        val prefs = UnfilterApp.prefs
        if (AutoMemory.count.value == 0) AutoMemory.load(prefs.learned)
        if (prefs.mode == Mode.PROXY) return startProxyOnly()
        try {
            val user = "u" + UUID.randomUUID().toString().take(8)
            val pass = UUID.randomUUID().toString()
            val p = ProxyServer(
                strategy = prefs.strategy,
                fallbacks = prefs.fallbacks,
                rules = prefs.rules,
                dns = DnsResolver(prefs.dns),
                blockQuic = prefs.blockQuic,
                auth = user to pass, // other apps on the phone can't use our proxy
                virtual = setOf(InetAddress.getByName(DNS_V4)),
                log = if (isDebuggable()) { m -> Log.d(TAG, m) } else null,
            ).start()
            proxy = p

            val b = Builder()
                .setSession(getString(R.string.app_name))
                .setMtu(MTU)
                .addAddress(TUN_V4, 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(DNS_V4)
                .setConfigureIntent(openAppIntent())
            // Only offer IPv6 to apps if the real network has it: otherwise apps pick IPv6, our proxy
            // can't reach the site, and the connection resets instead of falling back to IPv4
            tunV6 = prefs.ipv6 && realNetworkHasIpv6()
            if (tunV6) b.addAddress(TUN_V6, 128).addRoute("::", 0)
            b.addDisallowedApplication(packageName)
            for (app in prefs.excludedApps) runCatching { b.addDisallowedApplication(app) }
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)

            val fd = b.establish() ?: error("VPN permission was not granted")
            tun = fd

            val cfg = File(filesDir, "tunnel.yml")
            cfg.writeText(
                """
                tunnel:
                  mtu: $MTU
                  ipv4: $TUN_V4
                  ipv6: '$TUN_V6'
                socks5:
                  port: ${p.port}
                  address: 127.0.0.1
                  udp: 'udp'
                  username: '$user'
                  password: '$pass'
                misc:
                  task-stack-size: 81920
                """.trimIndent() + "\n" + if (isDebuggable()) {
                    val logFile = File(filesDir, "tunnel.log").also { it.delete() }
                    "  log-file: ${logFile.absolutePath}\n  log-level: info\n"
                } else "  log-level: warn\n"
            )
            check(TProxyService.TProxyStartService(cfg.absolutePath, fd.fd)) { "Tunnel failed to start" }
            watchNetwork()
            VpnState.status.value = Status.ON
            showNotification()
        } catch (e: Exception) {
            Log.e(TAG, "start failed", e)
            stopVpn()
            VpnState.error.value = e.message ?: e.javaClass.simpleName
            stopSelf()
        }
    }

    /** Proxy mode: no VPN, just the SOCKS5 proxy on a fixed local port for apps that support one. */
    private fun startProxyOnly() {
        val prefs = UnfilterApp.prefs
        try {
            proxy = ProxyServer(
                strategy = prefs.strategy,
                fallbacks = prefs.fallbacks,
                rules = prefs.rules,
                dns = DnsResolver(prefs.dns),
                blockQuic = prefs.blockQuic,
                log = if (isDebuggable()) { m -> Log.d(TAG, m) } else null,
                listenPort = prefs.proxyPort,
            ).start()
            proxyOnly = true
            VpnState.status.value = Status.ON
            showNotification()
        } catch (e: java.net.BindException) {
            stopVpn()
            VpnState.error.value = "Port ${prefs.proxyPort} is already in use by another app. Pick another port in Settings."
            stopSelf()
        } catch (e: Exception) {
            Log.e(TAG, "proxy start failed", e)
            stopVpn()
            VpnState.error.value = e.message ?: e.javaClass.simpleName
            stopSelf()
        }
    }

    private fun stopVpn() {
        if (AutoMemory.count.value > 0 || UnfilterApp.prefs.learned.isNotEmpty()) UnfilterApp.prefs.learned = AutoMemory.dump()
        proxyOnly = false
        netWatch?.let { runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } }
        netWatch = null
        runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
        runCatching { tun?.close() }
        tun = null
        runCatching { proxy?.close() }
        proxy = null
        VpnState.status.value = Status.OFF
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    }

    private fun realNetworkHasIpv6(): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java)
        val lp = cm.getLinkProperties(cm.activeNetwork ?: return false) ?: return false
        return lp.hasGlobalIpv6()
    }

    private fun LinkProperties.hasGlobalIpv6() = linkAddresses.any {
        val a = it.address
        a is Inet6Address && !a.isLinkLocalAddress && !a.isSiteLocalAddress &&
            (a.address[0].toInt() and 0xfe) != 0xfc // not a private fc00::/7 address
    }

    /** Our app is outside the VPN, so its default network is the real one: follow its IPv6 changes. */
    private fun watchNetwork() {
        if (Build.VERSION.SDK_INT < 26) return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                val v6 = UnfilterApp.prefs.ipv6 && lp.hasGlobalIpv6()
                if (v6 != tunV6) worker.execute { if (tun != null) { stopVpn(); startVpn() } }
            }
        }
        getSystemService(ConnectivityManager::class.java).registerDefaultNetworkCallback(cb)
        netWatch = cb
    }

    private fun isDebuggable() = applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0

    private fun openAppIntent() = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
    )

    private fun showNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "Connection status", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val on = VpnState.status.value == Status.ON
        val stop = PendingIntent.getService(
            this, 1, Intent(this, UnfilterVpn::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val n: Notification = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle(
                when {
                    !on -> "Connecting…"
                    proxyOnly -> "Unfilter proxy on 127.0.0.1:${UnfilterApp.prefs.proxyPort}"
                    else -> "Unfilter is on"
                }
            )
            .setContentText("Method: ${UnfilterApp.prefs.methodName}" + if (UnfilterApp.prefs.auto) " · auto" else "")
            .setContentIntent(openAppIntent())
            .setOngoing(true)
            .setSilent(true)
            .addAction(0, "Disconnect", stop)
            .build()
        try {
            ServiceCompat.startForeground(
                this, NOTIFICATION_ID, n,
                if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
            )
        } catch (e: Exception) {
            // Not fatal: a running VPN keeps the process alive anyway
            Log.w(TAG, "startForeground failed", e)
        }
    }

    companion object {
        private const val TAG = "Unfilter"
        private const val CHANNEL = "status"
        private const val NOTIFICATION_ID = 1
        private const val ACTION_START = "com.unfilter.app.START"
        private const val ACTION_STOP = "com.unfilter.app.STOP"
        private const val ACTION_RESTART = "com.unfilter.app.RESTART"
        private const val MTU = 8500
        private const val TUN_V4 = "198.18.0.1"
        private const val DNS_V4 = "198.18.0.2"
        private const val TUN_V6 = "fc00::1"

        @Volatile private var proxy: ProxyServer? = null

        fun start(ctx: Context) = ContextCompat.startForegroundService(ctx, intent(ctx, ACTION_START))
        fun stop(ctx: Context) {
            ctx.startService(intent(ctx, ACTION_STOP))
        }

        /** Re-applies settings that need a new tunnel (DNS, QUIC, IPv6, excluded apps, mode). */
        fun restartIfOn(ctx: Context) {
            if (VpnState.status.value != Status.OFF) ctx.startService(intent(ctx, ACTION_RESTART))
        }

        /** A new method takes effect for new connections immediately, without reconnecting. */
        fun applyStrategy() {
            proxy?.strategy = UnfilterApp.prefs.strategy
            proxy?.fallbacks = UnfilterApp.prefs.fallbacks
            proxy?.rules = UnfilterApp.prefs.rules
        }

        /** Bytes [sent, received] through the running proxy, or null when off. */
        fun traffic(): LongArray? = proxy?.let { longArrayOf(it.sentBytes(), it.receivedBytes()) }

        private fun intent(ctx: Context, action: String) = Intent(ctx, UnfilterVpn::class.java).setAction(action)
    }
}
