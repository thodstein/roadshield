package com.roadshield.app

import android.app.Application
import com.roadshield.app.di.appModule
import com.roadshield.app.util.NetworkMonitor
import org.koin.android.ext.koin.androidContext
import org.koin.core.context.startKoin

class RoadShieldApplication : Application() {
    lateinit var networkMonitor: NetworkMonitor
        private set

    override fun onCreate() {
        super.onCreate()
        startKoin {
            androidContext(this@RoadShieldApplication)
            modules(appModule)
        }
        try {
            networkMonitor = NetworkMonitor(this).also { it.start() }
        } catch (_: Throwable) {
            // Network monitoring is best-effort; never block app startup because of it.
        }
    }
}
