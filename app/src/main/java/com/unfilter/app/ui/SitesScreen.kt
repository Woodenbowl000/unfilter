package com.unfilter.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.unfilter.app.UnfilterApp
import com.unfilter.app.core.AutoMemory
import com.unfilter.app.core.Presets
import com.unfilter.app.core.SiteRule
import com.unfilter.app.core.SiteRules
import com.unfilter.app.vpn.UnfilterVpn

/** Per-site rules, plus what auto mode has learned (pin it, or forget it). */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SitesScreen(onBack: () -> Unit) {
    val prefs = UnfilterApp.prefs
    val rules = SiteRules.parse(prefs.siteRules)
    fun save(new: List<SiteRule>) {
        prefs.siteRules = SiteRules.format(new.distinctBy { it.site }.sortedBy { it.site })
        UnfilterVpn.applyStrategy()
    }
    val learnedCount by AutoMemory.count.collectAsState()
    val learned = remember(learnedCount) { AutoMemory.entries() }
    var newSite by remember { mutableStateOf("") }
    var newValue by remember { mutableStateOf(SiteRule.DIRECT) }

    fun add() {
        val site = SiteRules.normalize(newSite)
        if (!site.contains('.')) return
        save(rules.filter { it.site != site } + SiteRule(site, newValue))
        newSite = ""
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Site rules") },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            )
        },
    ) { pad ->
        LazyColumn(
            Modifier.padding(pad).fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item {
                Text(
                    "Pin a method to a site; it also covers the site's subdomains. Pinned sites skip auto mode. " +
                        "Use \"No tricks\" for sites that misbehave with any trick (banking, work VPN portals).",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = newSite, onValueChange = { newSite = it },
                            label = { Text("Site") }, placeholder = { Text("youtube.com") },
                            singleLine = true, modifier = Modifier.fillMaxWidth(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                            keyboardActions = KeyboardActions(onDone = { add() }),
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            MethodPicker(newValue, Modifier.weight(1f)) { newValue = it }
                            Spacer(Modifier.width(8.dp))
                            Button(onClick = ::add, enabled = SiteRules.normalize(newSite).contains('.')) { Text("Add") }
                        }
                    }
                }
            }
            if (rules.isNotEmpty()) item { SectionTitle("Your rules") }
            items(rules, key = { "r-" + it.site }) { r ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(r.site, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        MethodPicker(r.value) { v -> save(rules.map { if (it.site == r.site) it.copy(value = v) else it }) }
                    }
                    IconButton(onClick = { save(rules.filter { it.site != r.site }) }) { Icon(Icons.Filled.Delete, "Remove ${r.site}") }
                }
                HorizontalDivider()
            }
            item {
                SectionTitle("Learned by auto mode")
                Text(
                    if (learned.isEmpty()) "Nothing yet. When a site needs a different method, auto mode finds it and lists it here."
                    else "Sites where auto mode found that another method works. Pin one to keep it, or forget it to let auto mode try again.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            items(learned, key = { "l-" + it.first }) { (site, s) ->
                val pinned = rules.any { it.site == site }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(site, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(prefs.ruleName(SiteRules.valueFor(s)), style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    TextButton(enabled = !pinned, onClick = { save(rules + SiteRule(site, SiteRules.valueFor(s))) }) {
                        Text(if (pinned) "Pinned" else "Pin")
                    }
                    TextButton(onClick = { AutoMemory.forget(site); prefs.learned = AutoMemory.dump() }) { Text("Forget") }
                }
            }
            item { Spacer(Modifier.height(24.dp)) }
        }
    }
}

@Composable
private fun SectionTitle(t: String) {
    Text(t, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(top = 12.dp, bottom = 2.dp))
}

/** A dropdown of every choice: no tricks, each preset, Custom. */
@Composable
private fun MethodPicker(value: String, modifier: Modifier = Modifier, onPick: (String) -> Unit) {
    val prefs = UnfilterApp.prefs
    var open by remember { mutableStateOf(false) }
    val choices = listOf(SiteRule.DIRECT) + Presets.all.map { it.id } + Presets.CUSTOM_ID
    Box(modifier) {
        OutlinedButton(onClick = { open = true }, contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp)) {
            Text(prefs.ruleName(value), maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
            Icon(Icons.Filled.ArrowDropDown, null)
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            choices.forEach { c ->
                DropdownMenuItem(text = { Text(prefs.ruleName(c)) }, onClick = { open = false; onPick(c) })
            }
        }
    }
}
