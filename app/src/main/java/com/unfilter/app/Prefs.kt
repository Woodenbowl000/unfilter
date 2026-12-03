package com.unfilter.app

import android.content.Context
import androidx.compose.runtime.mutableStateOf
import com.unfilter.app.core.DnsMode
import com.unfilter.app.core.Presets
import com.unfilter.app.core.SiteRule
import com.unfilter.app.core.SiteRules
import com.unfilter.app.core.Strategy
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty

/** How other apps reach Unfilter. */
enum class Mode {
    /** Captures every app's traffic through Android's VPN slot. */
    VPN,
    /** Only a SOCKS5 proxy on 127.0.0.1, for apps (or another VPN like AdGuard) that can use one. */
    PROXY,
}

/** Settings, persisted and observable by Compose. */
class Prefs(ctx: Context) {
    private val sp = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)

    private inner class Pref<T>(
        private val key: String,
        def: T,
        private val read: (String?) -> T?,
        private val write: (T) -> String,
    ) : ReadWriteProperty<Any?, T> {
        private val state = mutableStateOf(read(sp.getString(key, null)) ?: def)
        override fun getValue(thisRef: Any?, property: KProperty<*>) = state.value
        override fun setValue(thisRef: Any?, property: KProperty<*>, value: T) {
            state.value = value
            sp.edit().putString(key, write(value)).apply()
        }
    }

    private fun str(key: String, def: String) = Pref(key, def, { it }, { it })
    private fun bool(key: String, def: Boolean) = Pref(key, def, { it?.toBooleanStrictOrNull() }, { it.toString() })
    private fun lines(key: String, def: List<String>) =
        Pref(key, def, { s -> s?.split('\n')?.filter { it.isNotBlank() } }, { it.joinToString("\n") })

    var presetId by str("preset", Presets.DEFAULT_ID)
    var custom by Pref("custom", Presets.byId(Presets.DEFAULT_ID)!!.strategy,
        { s -> s?.let { runCatching { Strategy.decode(it) }.getOrNull() } }, { it.encode() })
    var dns by Pref("dns", DnsMode.CLOUDFLARE, { s -> DnsMode.entries.firstOrNull { it.name == s } }, { it.name })
    var blockQuic by bool("block_quic", true)
    var ipv6 by bool("ipv6", true)
    var excludedApps by lines("excluded", emptyList())
    var sites by lines("sites", DEFAULT_SITES)
    /** Auto mode: retry blocked sites with other methods and remember what worked. */
    var auto by bool("auto", true)
    /** Methods auto mode learned per site (see AutoMemory). Saved when the connection stops. */
    var learned by lines("learned", emptyList())
    /** Per-site rules, "site<TAB>value" (see SiteRules). */
    var siteRules by lines("site_rules", emptyList())
    var mode by Pref("mode", Mode.VPN, { s -> Mode.entries.firstOrNull { it.name == s } }, { it.name })
    var proxyPort by Pref("proxy_port", 1080, { it?.toIntOrNull() }, { it.toString() })
    /** One-line result of the last "Find what works", shown on the home screen. */
    var finderNote by str("finder_note", "")

    val strategy: Strategy
        get() = if (presetId == Presets.CUSTOM_ID) custom else (Presets.byId(presetId) ?: Presets.byId(Presets.DEFAULT_ID)!!).strategy

    val methodName: String
        get() = if (presetId == Presets.CUSTOM_ID) "Custom" else Presets.byId(presetId)?.name ?: "Record split + disorder"

    /** The rules ready for the proxy ("custom" means the Custom method as currently set). */
    val rules: SiteRules
        get() = SiteRules(SiteRules.parse(siteRules)) { v -> if (v == Presets.CUSTOM_ID) custom else SiteRules.resolveBasic(v) }

    /** Name of a rule value for display. */
    fun ruleName(value: String): String = when {
        value == SiteRule.DIRECT -> "No tricks"
        value == Presets.CUSTOM_ID -> "Custom"
        value.startsWith("s:") -> runCatching { Strategy.decode(value.removePrefix("s:")).describe() }.getOrDefault("?")
        else -> Presets.byId(value)?.name ?: "Unknown method"
    }

    /** Fallback methods for auto mode, or none when it's off. */
    val fallbacks: List<Strategy> get() = if (auto) Presets.autoFallbacks else emptyList()

    companion object {
        val DEFAULT_SITES = listOf(
            "www.youtube.com", "x.com", "discord.com", "www.instagram.com",
            "telegram.org", "www.reddit.com", "www.google.com",
        )
    }
}
