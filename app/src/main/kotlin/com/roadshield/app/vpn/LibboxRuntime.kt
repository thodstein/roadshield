package com.roadshield.app.vpn

import android.content.Context
import libbox.Libbox
import libbox.SetupOptions
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Process-wide one-time libbox initialization shared by the VPN service and the headless
 * node vetter. `Libbox.setup` mutates Go package globals and must not be called twice.
 */
object LibboxRuntime {
    private val initialized = AtomicBoolean(false)

    /** Returns true when this call performed setup, false when already initialized. */
    fun ensureSetup(
        context: Context,
        appVersion: String,
    ): Boolean {
        if (!initialized.compareAndSet(false, true)) return false
        val appContext = context.applicationContext ?: context
        val setup =
            SetupOptions().apply {
                basePath = appContext.filesDir.absolutePath
                workingPath = appContext.filesDir.absolutePath
                tempPath = appContext.cacheDir.absolutePath
                fixAndroidStack = true
                logMaxLines = 500
                debug = false
                this.appVersion = appVersion
                appMarketingVersion = appVersion
                crashReportSource = "roadshield"
            }
        try {
            Libbox.setup(setup)
        } catch (err: Throwable) {
            initialized.set(false)
            throw err
        }
        return true
    }
}
