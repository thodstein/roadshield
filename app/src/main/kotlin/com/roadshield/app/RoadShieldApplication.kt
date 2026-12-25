package com.roadshield.app

import android.app.Application
import com.roadshield.app.di.appModule
import com.roadshield.app.runtime.VpnRuntime
import com.roadshield.app.util.NetworkMonitor
import org.koin.android.ext.koin.androidContext
import org.koin.core.context.startKoin
import java.io.File

class RoadShieldApplication : Application() {
    lateinit var networkMonitor: NetworkMonitor
        private set

    override fun onCreate() {
        super.onCreate()
        startKoin {
            androidContext(this@RoadShieldApplication)
            modules(appModule)
        }
        collectPreviousCrashLog()
        try {
            networkMonitor = NetworkMonitor(this).also { it.start() }
        } catch (_: Throwable) {
            // Network monitoring is best-effort; never block app startup because of it.
        }
    }

    private fun collectPreviousCrashLog() {
        try {
            val crashFile = File(filesDir, "CrashReport-roadshield.log")
            if (!crashFile.exists() || crashFile.length() == 0L) return
            crashFile.readLines().takeLast(40).forEach { line ->
                VpnRuntime.appendLog("prev-crash: $line")
            }
            val archived = File(filesDir, "CrashReport-roadshield.old.log")
            if (archived.exists()) archived.delete()
            crashFile.renameTo(archived)
        } catch (_: Throwable) {
            // Diagnostics are best-effort and must never block startup.
        }
    }
}
