package com.unfilter.app

import android.content.Context
import androidx.compose.runtime.mutableStateOf
import com.unfilter.app.core.DnsMode
import com.unfilter.app.core.Presets
import com.unfilter.app.core.Strategy
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty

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
    /** One-line result of the last "Find what works", shown on the home screen. */
    var finderNote by str("finder_note", "")

    val strategy: Strategy
        get() = if (presetId == Presets.CUSTOM_ID) custom else (Presets.byId(presetId) ?: Presets.byId(Presets.DEFAULT_ID)!!).strategy

    val methodName: String
        get() = if (presetId == Presets.CUSTOM_ID) "Custom" else Presets.byId(presetId)?.name ?: "Record split + disorder"

    companion object {
        val DEFAULT_SITES = listOf(
            "www.youtube.com", "x.com", "discord.com", "www.instagram.com",
            "telegram.org", "www.reddit.com", "www.google.com",
        )
    }
}
