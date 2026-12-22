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
        networkMonitor = NetworkMonitor(this).also { it.start() }
    }
}
