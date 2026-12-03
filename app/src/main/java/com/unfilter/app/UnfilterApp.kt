package com.unfilter.app

import android.app.Application
import kotlinx.coroutines.flow.MutableStateFlow

class UnfilterApp : Application() {
    override fun onCreate() {
        super.onCreate()
        prefs = Prefs(this)
        com.unfilter.app.core.Presets.md5Available =
            runCatching { com.unfilter.app.core.Native.md5Supported() }.getOrDefault(false)
    }

    companion object {
        lateinit var prefs: Prefs
            private set
    }
}

enum class Status { OFF, CONNECTING, ON }

/** Connection state shared by the service, the screen and the quick-settings tile. */
object VpnState {
    val status = MutableStateFlow(Status.OFF)
    val error = MutableStateFlow<String?>(null)
}

object BuildConfigInfo {
    fun version(ctx: android.content.Context): String =
        runCatching { ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName }.getOrNull() ?: ""
}
