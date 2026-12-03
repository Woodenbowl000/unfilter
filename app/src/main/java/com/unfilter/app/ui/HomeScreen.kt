package com.unfilter.app.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.TravelExplore
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.unfilter.app.Mode
import com.unfilter.app.Status
import com.unfilter.app.core.AutoMemory
import com.unfilter.app.UnfilterApp
import com.unfilter.app.VpnState
import com.unfilter.app.vpn.UnfilterVpn
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(onConnect: () -> Unit, onDisconnect: () -> Unit, onFinder: () -> Unit, onSettings: () -> Unit) {
    val status by VpnState.status.collectAsState()
    val error by VpnState.error.collectAsState()
    val prefs = UnfilterApp.prefs

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Unfilter") },
                actions = {
                    IconButton(onClick = onSettings) { Icon(Icons.Outlined.Settings, contentDescription = "Settings") }
                },
            )
        },
    ) { pad ->
        Column(
            Modifier.padding(pad).fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Spacer(Modifier.height(28.dp))
            PowerButton(status) { if (status == Status.OFF) onConnect() else onDisconnect() }
            Spacer(Modifier.height(20.dp))
            Text(
                when (status) {
                    Status.OFF -> "Not connected"
                    Status.CONNECTING -> "Connecting…"
                    Status.ON -> "Connected"
                },
                style = MaterialTheme.typography.headlineSmall,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                when (status) {
                    Status.OFF -> "Tap the button to open blocked sites"
                    Status.CONNECTING -> "Setting up…"
                    Status.ON -> if (prefs.mode == Mode.PROXY)
                        "Proxy running at 127.0.0.1:${prefs.proxyPort}\nSet it as a SOCKS5 proxy in your app"
                    else "Blocked sites should open now"
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            if (status == Status.ON) Traffic()
            error?.let { ErrorCard(it) }

            Spacer(Modifier.height(28.dp))
            val learned by AutoMemory.count.collectAsState()
            InfoCard(
                Icons.Outlined.Tune, "Method",
                prefs.methodName + if (prefs.auto) " + Auto" else "",
                if (prefs.auto) "Blocked sites are retried with other methods automatically" +
                    (if (learned > 0) " · learned $learned" else "")
                else prefs.strategy.describe(),
                onSettings,
            )
            Spacer(Modifier.height(12.dp))
            val finding by FinderJob.running
            InfoCard(
                Icons.Outlined.TravelExplore,
                "Sites still not opening?",
                if (finding) "Testing methods…" else "Find what works",
                prefs.finderNote.ifBlank { "Tries every method on your network and picks the best one" },
                onFinder,
            )
            Spacer(Modifier.height(12.dp))
            InfoCard(Icons.Outlined.Dns, "Secure DNS", prefs.dns.label, prefs.dns.blurb, onSettings)
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun PowerButton(status: Status, onClick: () -> Unit) {
    val c = MaterialTheme.colorScheme
    val bg by animateColorAsState(
        when (status) {
            Status.ON -> c.primary
            Status.CONNECTING -> c.primaryContainer
            Status.OFF -> c.surfaceVariant
        }, label = "bg"
    )
    val fg by animateColorAsState(
        when (status) {
            Status.ON -> c.onPrimary
            Status.CONNECTING -> c.onPrimaryContainer
            Status.OFF -> c.onSurfaceVariant
        }, label = "fg"
    )
    val pulse = rememberInfiniteTransition(label = "pulse")
    val a by pulse.animateFloat(1f, 0.45f, infiniteRepeatable(tween(700), RepeatMode.Reverse), label = "a")
    Box(
        Modifier
            .size(184.dp)
            .clip(CircleShape)
            .background(bg)
            .clickable(role = Role.Button, onClick = onClick)
            .semantics { contentDescription = if (status == Status.OFF) "Connect" else "Disconnect" },
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            Icons.Filled.PowerSettingsNew, contentDescription = null, tint = fg,
            modifier = Modifier.size(76.dp).alpha(if (status == Status.CONNECTING) a else 1f),
        )
    }
}

@Composable
private fun Traffic() {
    var text by remember { mutableStateOf("") }
    LaunchedEffect(Unit) {
        while (true) {
            UnfilterVpn.traffic()?.let { text = "↑ ${bytes(it[0])}   ↓ ${bytes(it[1])}" }
            delay(1000)
        }
    }
    if (text.isNotEmpty()) {
        Spacer(Modifier.height(8.dp))
        Text(text, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
    }
}

private fun bytes(n: Long): String = when {
    n < 1024 -> "$n B"
    n < 1024 * 1024 -> "%.1f KB".format(n / 1024.0)
    n < 1024L * 1024 * 1024 -> "%.1f MB".format(n / (1024.0 * 1024))
    else -> "%.2f GB".format(n / (1024.0 * 1024 * 1024))
}

@Composable
private fun ErrorCard(msg: String) {
    Spacer(Modifier.height(16.dp))
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.ErrorOutline, null, tint = MaterialTheme.colorScheme.onErrorContainer)
            Spacer(Modifier.width(12.dp))
            Text(msg, color = MaterialTheme.colorScheme.onErrorContainer, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun InfoCard(icon: ImageVector, label: String, title: String, sub: String, onClick: () -> Unit) {
    Card(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, null, tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(16.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
