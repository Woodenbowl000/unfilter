package com.unfilter.app.vpn

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.unfilter.app.Mode
import com.unfilter.app.Status
import com.unfilter.app.UnfilterApp
import com.unfilter.app.VpnState
import com.unfilter.app.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/** Quick-settings tile: one tap on/off from the notification shade. */
class ToggleTile : TileService() {
    private var watch: Job? = null

    override fun onStartListening() {
        watch = CoroutineScope(Dispatchers.Main).launch {
            VpnState.status.collect { render(it) }
        }
    }

    override fun onStopListening() {
        watch?.cancel()
    }

    override fun onClick() {
        if (VpnState.status.value != Status.OFF) {
            UnfilterVpn.stop(this)
            return
        }
        // First time (no VPN permission yet) or a start the system refuses: open the app instead
        val ready = UnfilterApp.prefs.mode == Mode.PROXY || VpnService.prepare(this) == null
        val ok = ready && runCatching { UnfilterVpn.start(this) }.isSuccess
        if (!ok) openApp()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openApp() {
        val i = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .putExtra(MainActivity.EXTRA_CONNECT, true)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(i)
        }
    }

    private fun render(s: Status) {
        val t = qsTile ?: return
        t.state = if (s == Status.OFF) Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
        if (Build.VERSION.SDK_INT >= 29) t.subtitle = when (s) {
            Status.OFF -> "Off"
            Status.CONNECTING -> "Connecting…"
            Status.ON -> "On"
        }
        t.updateTile()
    }
}
