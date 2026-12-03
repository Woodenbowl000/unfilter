package com.unfilter.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import com.unfilter.app.Mode
import com.unfilter.app.UnfilterApp
import com.unfilter.app.VpnState
import com.unfilter.app.vpn.UnfilterVpn

class MainActivity : ComponentActivity() {
    private var askedNotifications = false

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == RESULT_OK) UnfilterVpn.start(this)
        else VpnState.error.value = "Unfilter needs the VPN permission to work. Tap the button and choose OK."
    }

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        connectNow() // works either way; the notification just adds a Disconnect button
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            UnfilterTheme {
                AppRoot(onConnect = ::connect, onDisconnect = { UnfilterVpn.stop(this) })
            }
        }
        handle(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(i: Intent?) {
        if (i?.getBooleanExtra(EXTRA_CONNECT, false) == true) {
            i.removeExtra(EXTRA_CONNECT)
            connect()
        }
    }

    private fun connect() {
        VpnState.error.value = null
        if (Build.VERSION.SDK_INT >= 33 && !askedNotifications &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            askedNotifications = true
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        connectNow()
    }

    private fun connectNow() {
        val ask = if (UnfilterApp.prefs.mode == Mode.PROXY) null else VpnService.prepare(this)
        if (ask != null) vpnPermission.launch(ask) else UnfilterVpn.start(this)
    }

    companion object {
        const val EXTRA_CONNECT = "connect"
    }
}

enum class Screen { HOME, FINDER, SETTINGS, APPS, SITES }

@Composable
private fun AppRoot(onConnect: () -> Unit, onDisconnect: () -> Unit) {
    var screen by rememberSaveable { mutableStateOf(Screen.HOME) }
    BackHandler(screen != Screen.HOME) {
        screen = if (screen == Screen.APPS || screen == Screen.SITES) Screen.SETTINGS else Screen.HOME
    }
    when (screen) {
        Screen.HOME -> HomeScreen(
            onConnect = onConnect, onDisconnect = onDisconnect,
            onFinder = { screen = Screen.FINDER }, onSettings = { screen = Screen.SETTINGS },
        )
        Screen.FINDER -> FinderScreen(onBack = { screen = Screen.HOME })
        Screen.SETTINGS -> SettingsScreen(
            onBack = { screen = Screen.HOME }, onApps = { screen = Screen.APPS }, onSites = { screen = Screen.SITES },
        )
        Screen.SITES -> SitesScreen(onBack = { screen = Screen.SETTINGS })
        Screen.APPS -> AppsScreen(onBack = { screen = Screen.SETTINGS })
    }
}
