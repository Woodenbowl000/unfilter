package com.unfilter.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.unfilter.app.UnfilterApp
import com.unfilter.app.core.DnsResolver
import com.unfilter.app.core.Finder
import com.unfilter.app.vpn.UnfilterVpn
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/** Runs outside the screen so the test keeps going if the user leaves it. */
object FinderJob {
    val running = mutableStateOf(false)
    val progress = mutableStateOf(0f)
    val rows = mutableStateListOf<Finder.Row>()
    val outcome = mutableStateOf<Finder.Outcome?>(null)
    val sites = mutableStateListOf<String>()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    fun start() {
        if (running.value) return
        val prefs = UnfilterApp.prefs
        running.value = true
        progress.value = 0f
        rows.clear()
        outcome.value = null
        sites.clear(); sites += prefs.sites
        scope.launch {
            try {
                val o = Finder(DnsResolver(prefs.dns)).run(prefs.sites) { row, done, total ->
                    rows += row
                    progress.value = done.toFloat() / total
                }
                outcome.value = o
                val n = o.sites.size
                val best = o.best
                val ip = if (o.unreachable.isEmpty()) "" else " · ${o.unreachable.size} blocked by IP"
                prefs.finderNote = when {
                    o.nothingBlocked -> "Last test: nothing to fix, sites open without Unfilter$ip"
                    best != null -> {
                        prefs.presetId = best.preset!!.id
                        UnfilterVpn.applyStrategy()
                        "Last test picked \"${best.label}\": ${best.score}/$n sites open (${o.baseline.score} without)$ip"
                    }
                    else -> "Last test: no method helped$ip"
                }
            } finally {
                running.value = false
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun FinderScreen(onBack: () -> Unit) {
    val prefs = UnfilterApp.prefs
    val running by FinderJob.running
    val outcome by FinderJob.outcome
    var newSite by remember { mutableStateOf("") }

    fun addSite() {
        val s = newSite.trim().removePrefix("https://").removePrefix("http://").substringBefore('/').lowercase()
        if (s.contains('.') && s !in prefs.sites) prefs.sites = prefs.sites + s
        newSite = ""
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Find what works") },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            )
        },
    ) { pad ->
        LazyColumn(
            Modifier.padding(pad).fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Text(
                    "Unfilter tries each method on the sites below and picks the one that opens the most. " +
                        "It takes under a minute, and works whether you're connected or not.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            item {
                Text("Test sites", style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(4.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    prefs.sites.forEach { site ->
                        InputChip(
                            selected = false,
                            enabled = !running,
                            onClick = { prefs.sites = prefs.sites - site },
                            label = { Text(site) },
                            trailingIcon = { Icon(Icons.Filled.Close, "Remove $site", Modifier.size(16.dp)) },
                        )
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = newSite, onValueChange = { newSite = it },
                        label = { Text("Add a site that won't open") },
                        placeholder = { Text("example.com") },
                        singleLine = true, enabled = !running,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { addSite() }),
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(8.dp))
                    TextButton(onClick = ::addSite, enabled = !running && newSite.isNotBlank()) { Text("Add") }
                }
            }
            item {
                if (running) {
                    Column {
                        LinearProgressIndicator(progress = { FinderJob.progress.value }, modifier = Modifier.fillMaxWidth())
                        Spacer(Modifier.height(6.dp))
                        Text("Testing… you can leave this screen", style = MaterialTheme.typography.bodySmall)
                    }
                } else {
                    Button(onClick = FinderJob::start, enabled = prefs.sites.isNotEmpty(), modifier = Modifier.fillMaxWidth()) {
                        Text(if (outcome == null) "Start test" else "Test again")
                    }
                }
            }
            outcome?.let { o -> item { Verdict(o) } }
            items(FinderJob.rows, key = { it.label }) { row ->
                ResultRow(row, FinderJob.sites, isBest = outcome?.best === row)
            }
        }
    }
}

@Composable
private fun Verdict(o: Finder.Outcome) {
    val best = o.best
    val n = o.sites.size
    val failing = o.stillFailing
    val (title, main) = when {
        o.reachable == 0 -> "Sites are blocked by IP" to ""
        o.nothingBlocked -> "Nothing to fix here" to
            "The sites Unfilter can reach already open without it on this network. If a site fails in your browser, add it and test again."
        best != null -> "Using \"${best.label}\"" to
            "It opens ${best.score} of $n sites (${o.baseline.score} without Unfilter). It's now your method." +
            if (failing.isNotEmpty()) " Still not opening: ${failing.joinToString()}." else ""
        else -> "No method helped" to
            "${failing.joinToString()} still won't open with any method. The filter on this network may be stricter " +
            "than these tricks; try the Custom method with a different decoy range."
    }
    val ipNote = if (o.unreachable.isEmpty()) "" else
        "${o.unreachable.joinToString()} can't be reached at all from this network: it's blocked by IP address. " +
            "Unfilter only hides site names, so those need a full VPN."
    val body = listOf(main, ipNote).filter { it.isNotEmpty() }.joinToString("\n\n")
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(4.dp))
            Text(body, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ResultRow(row: Finder.Row, sites: List<String>, isBest: Boolean) {
    var open by remember { mutableStateOf(false) }
    val prefs = UnfilterApp.prefs
    Card(onClick = { open = !open }, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        row.label + if (isBest) "  ★ best" else "",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = if (isBest) FontWeight.Bold else null,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.padding(top = 6.dp)) {
                        row.results.forEach { ok ->
                            Box(Modifier.size(10.dp).background(if (ok) OK else BAD, CircleShape))
                        }
                    }
                }
                Text("${row.score}/${row.results.size}", style = MaterialTheme.typography.titleMedium)
            }
            if (open) {
                Spacer(Modifier.height(8.dp))
                sites.zip(row.results).forEach { (site, ok) ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(if (ok) Icons.Filled.Check else Icons.Filled.Close, null, tint = if (ok) OK else BAD, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(site, style = MaterialTheme.typography.bodySmall)
                    }
                }
                row.preset?.let { p ->
                    if (prefs.presetId != p.id) {
                        Spacer(Modifier.height(8.dp))
                        FilledTonalButton(onClick = { prefs.presetId = p.id; UnfilterVpn.applyStrategy() }) { Text("Use this method") }
                    } else {
                        Text("In use", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.padding(top = 8.dp))
                    }
                }
            }
        }
    }
}

private val OK = Color(0xFF2E9E5B)
private val BAD = Color(0xFFD14343)
