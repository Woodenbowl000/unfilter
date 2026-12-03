package com.unfilter.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Remove
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import com.unfilter.app.BuildConfigInfo
import com.unfilter.app.Mode
import com.unfilter.app.core.AutoMemory
import com.unfilter.app.UnfilterApp
import com.unfilter.app.core.Anchor
import com.unfilter.app.core.Cut
import com.unfilter.app.core.DnsMode
import com.unfilter.app.core.Method
import com.unfilter.app.core.Pos
import com.unfilter.app.core.Presets
import com.unfilter.app.core.Strategy
import com.unfilter.app.vpn.UnfilterVpn

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(onBack: () -> Unit, onApps: () -> Unit, onSites: () -> Unit) {
    val prefs = UnfilterApp.prefs
    val ctx = LocalContext.current
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Settings") },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            )
        },
    ) { pad ->
        LazyColumn(Modifier.padding(pad).fillMaxSize()) {
            section("Unblocking method", "Changes apply to new connections right away.")
            item("auto") {
                SwitchRow(
                    "Auto mode (recommended)",
                    "If a site doesn't open, Unfilter tries other methods for it and remembers the one that works",
                    prefs.auto,
                ) { prefs.auto = it; UnfilterVpn.applyStrategy() }
                val learned by AutoMemory.count.collectAsState()
                if (prefs.auto && learned > 0) Row(
                    Modifier.fillMaxWidth().padding(start = 20.dp, end = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        "Learned a method for $learned ${if (learned == 1) "site" else "sites"}",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { AutoMemory.clear(); prefs.learned = emptyList() }) { Text("Forget") }
                }
            }
            Presets.all.forEach { p ->
                item(p.id) {
                    RadioRow(prefs.presetId == p.id, p.name, p.blurb, p.strategy.describe()) {
                        prefs.presetId = p.id
                        UnfilterVpn.applyStrategy()
                    }
                }
            }
            item("custom") {
                RadioRow(prefs.presetId == Presets.CUSTOM_ID, "Custom", "Pick the trick yourself", prefs.custom.describe()) {
                    prefs.presetId = Presets.CUSTOM_ID
                    UnfilterVpn.applyStrategy()
                }
                if (prefs.presetId == Presets.CUSTOM_ID) CustomEditor()
            }

            section("Secure DNS", "Many networks also block sites by faking DNS answers. Encrypted DNS stops that.")
            DnsMode.entries.forEach { m ->
                item(m.name) {
                    RadioRow(prefs.dns == m, m.label, m.blurb) {
                        prefs.dns = m
                        UnfilterVpn.restartIfOn(ctx)
                    }
                }
            }

            item("sites") {
                val n = prefs.siteRules.size
                Row(
                    Modifier.fillMaxWidth().clickable(onClick = onSites).padding(horizontal = 20.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Site rules", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            (if (n == 0) "Pin a method (or no tricks) to particular sites" else "$n ${if (n == 1) "rule" else "rules"}") +
                                " · see what auto mode learned",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null)
                }
            }

            section("How apps connect")
            item("mode-vpn") {
                RadioRow(prefs.mode == Mode.VPN, "Whole phone (VPN)", "Every app goes through Unfilter. Uses Android's VPN slot.") {
                    prefs.mode = Mode.VPN; UnfilterVpn.restartIfOn(ctx)
                }
            }
            item("mode-proxy") {
                RadioRow(
                    prefs.mode == Mode.PROXY, "Proxy only",
                    "Runs a SOCKS5 proxy on this phone for apps that support one (AdGuard, Telegram, browsers). " +
                        "Keeps your VPN slot free. Any app on this phone can use the proxy.",
                ) {
                    prefs.mode = Mode.PROXY; UnfilterVpn.restartIfOn(ctx)
                }
                if (prefs.mode == Mode.PROXY) PortEditor()
            }

            section("Connection")
            item("quic") {
                SwitchRow(
                    "Block QUIC (recommended)",
                    "Makes YouTube and others use the normal connection, which Unfilter can fix",
                    prefs.blockQuic,
                ) { prefs.blockQuic = it; UnfilterVpn.restartIfOn(ctx) }
            }
            if (prefs.mode == Mode.VPN) item("ipv6") {
                SwitchRow("IPv6", "Used automatically when your network has IPv6. Turn off if some sites stop loading.", prefs.ipv6) {
                    prefs.ipv6 = it; UnfilterVpn.restartIfOn(ctx)
                }
            }
            if (prefs.mode == Mode.VPN) item("apps") {
                Row(
                    Modifier.fillMaxWidth().clickable(onClick = onApps).padding(horizontal = 20.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text("Apps that skip Unfilter", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            prefs.excludedApps.size.let { if (it == 0) "None — every app goes through Unfilter" else "$it apps" },
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, null)
                }
            }

            section("About")
            item("about") {
                Text(
                    "Unfilter ${BuildConfigInfo.version(ctx)}\n\n" +
                        "Filters usually read the site name from the first packet of each connection. Unfilter cuts " +
                        "and reorders that packet on your phone so the filter can't read it, while the site still " +
                        "gets everything. Your traffic goes straight to the sites: there's no server in between, " +
                        "your IP address doesn't change, and it is not a privacy VPN.\n\n" +
                        "Tunnel: hev-socks5-tunnel (MIT licence).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
                )
                Spacer(Modifier.height(24.dp))
            }
        }
    }
}

private fun LazyListScope.section(title: String, sub: String? = null) {
    item("h-$title") {
        Column(Modifier.padding(start = 20.dp, end = 20.dp, top = 20.dp, bottom = 4.dp)) {
            HorizontalDivider(Modifier.padding(bottom = 16.dp))
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
            sub?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun RadioRow(selected: Boolean, title: String, sub: String, tech: String? = null, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null, modifier = Modifier.padding(8.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            tech?.let {
                Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.outline)
            }
        }
    }
}

@Composable
private fun SwitchRow(title: String, sub: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().toggleable(checked, role = Role.Switch, onValueChange = onChange)
            .padding(horizontal = 20.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = null)
    }
}

@Composable
private fun PortEditor() {
    val prefs = UnfilterApp.prefs
    val ctx = LocalContext.current
    var text by remember { mutableStateOf(prefs.proxyPort.toString()) }
    val port = text.toIntOrNull()?.takeIf { it in 1024..65535 }
    fun apply() {
        if (port != null && port != prefs.proxyPort) { prefs.proxyPort = port; UnfilterVpn.restartIfOn(ctx) }
    }
    Column(Modifier.fillMaxWidth().padding(start = 60.dp, end = 20.dp, bottom = 8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = text, onValueChange = { v -> text = v.filter(Char::isDigit).take(5) },
                label = { Text("Port") }, singleLine = true, isError = port == null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { apply() }),
                modifier = Modifier.weight(1f),
            )
            Spacer(Modifier.width(8.dp))
            TextButton(onClick = ::apply, enabled = port != null && port != prefs.proxyPort) { Text("Apply") }
        }
        Text(
            "In your app, set a SOCKS5 proxy: server 127.0.0.1, port ${prefs.proxyPort}, no password.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 4.dp),
        )
    }
}

/** One cut (method + position) plus an optional TLS-record split: enough to express most working setups. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CustomEditor() {
    val prefs = UnfilterApp.prefs
    val s = prefs.custom
    val cut = s.cuts.firstOrNull() ?: Cut(Method.SPLIT, Pos(1, Anchor.HOST))
    fun save(new: Strategy) {
        prefs.custom = new
        UnfilterVpn.applyStrategy()
    }
    fun setCut(c: Cut) = save(s.copy(cuts = listOf(c)))

    Card(Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Trick", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(Method.SPLIT to "Split", Method.DISORDER to "Disorder", Method.OOB to "Out-of-band", Method.DISOOB to "Disorder + OOB", Method.FAKE to "Fake packet")
                    .forEach { (m, label) ->
                        FilterChip(cut.method == m, onClick = { setCut(cut.copy(method = m)) }, label = { Text(label) })
                    }
            }
            Text("Where to cut", style = MaterialTheme.typography.labelLarge)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(Anchor.START to "From the start", Anchor.HOST to "At the site name", Anchor.HOST_MID to "Middle of the name", Anchor.HOST_END to "After the name")
                    .forEach { (a, label) ->
                        FilterChip(cut.pos.anchor == a, onClick = { setCut(cut.copy(pos = cut.pos.copy(anchor = a))) }, label = { Text(label) })
                    }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Offset", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                IconButton(onClick = { setCut(cut.copy(pos = cut.pos.copy(offset = cut.pos.offset - 1))) }) { Icon(Icons.Filled.Remove, "Less") }
                Text("${cut.pos.offset}", style = MaterialTheme.typography.titleMedium)
                IconButton(onClick = { setCut(cut.copy(pos = cut.pos.copy(offset = cut.pos.offset + 1))) }) { Icon(Icons.Filled.Add, "More") }
            }
            if (cut.method == Method.FAKE) SwitchRowCompact("Measure the decoy range per site (recommended)", s.fakeTtl == Strategy.AUTO_TTL) {
                save(s.copy(fakeTtl = if (it) Strategy.AUTO_TTL else 8))
            }
            if (cut.method == Method.FAKE && s.fakeTtl != Strategy.AUTO_TTL) Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Decoy range (TTL)", style = MaterialTheme.typography.bodyMedium)
                    Text("Lower if sites break, higher if the filter still blocks",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                IconButton(onClick = { save(s.copy(fakeTtl = (s.fakeTtl - 1).coerceAtLeast(1))) }) { Icon(Icons.Filled.Remove, "Lower") }
                Text("${s.fakeTtl}", style = MaterialTheme.typography.titleMedium)
                IconButton(onClick = { save(s.copy(fakeTtl = (s.fakeTtl + 1).coerceAtMost(30))) }) { Icon(Icons.Filled.Add, "Higher") }
            }
            if (cut.method == Method.FAKE && Presets.md5Available) {
                SwitchRowCompact("Server drops the decoy (TCP signature)", s.md5) { save(s.copy(md5 = it)) }
            }
            SwitchRowCompact("Also split the TLS record at the name", s.tlsRecs.isNotEmpty()) {
                save(s.copy(tlsRecs = if (it) listOf(Pos(1, Anchor.HOST)) else emptyList()))
            }
            SwitchRowCompact("Label the record as TLS 1.3", s.rv13) { save(s.copy(rv13 = it)) }
            SwitchRowCompact("Disguise plain-HTTP Host header", s.httpTricks) { save(s.copy(httpTricks = it)) }
        }
    }
}

@Composable
private fun SwitchRowCompact(title: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().toggleable(checked, role = Role.Switch, onValueChange = onChange).padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(title, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = null)
    }
}
