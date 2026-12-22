package com.roadshield.app.di

import com.roadshield.app.data.RoadShieldRepository
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.util.NetworkMonitor
import com.roadshield.core.storage.KeystoreSecretStore
import com.roadshield.core.storage.SecretStore
import com.roadshield.core.storage.SettingsStore
import org.koin.android.ext.koin.androidContext
import org.koin.core.module.dsl.viewModel
import org.koin.dsl.module

val appModule =
    module {
        single { SettingsStore(androidContext()) }
        single<SecretStore> { KeystoreSecretStore(androidContext()) }
        single { NetworkMonitor(androidContext()) }
        single { RoadShieldRepository(androidContext(), get(), get(), get()) }
        viewModel { RoadShieldViewModel(get(), androidContext()) }
    }
