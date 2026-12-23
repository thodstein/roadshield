package com.roadshield.core.storage

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.roadshieldDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "roadshield_settings",
)

/**
 * Non-secret settings storage (DataStore). Secrets must go through [SecretStore].
 */
class SettingsStore(
    context: Context,
) {
    private val dataStore = context.applicationContext.roadshieldDataStore

    val profileJson: Flow<String?> = dataStore.data.map { it[PROFILE_JSON] }

    val quarantineJson: Flow<String?> = dataStore.data.map { it[QUARANTINE_JSON] }

    val networkProfilesJson: Flow<String?> = dataStore.data.map { it[NETWORK_PROFILES_JSON] }

    val syncMetaJson: Flow<String?> = dataStore.data.map { it[SYNC_META_JSON] }

    val lastSrsUpdateEpochMs: Flow<Long> = dataStore.data.map { it[LAST_SRS_UPDATE] ?: 0L }

    val biometricLockEnabled: Flow<Boolean> = dataStore.data.map { it[BIOMETRIC_LOCK_ENABLED] ?: false }

    suspend fun currentProfileJson(): String? = profileJson.first()

    suspend fun saveBiometricLockEnabled(enabled: Boolean) {
        dataStore.edit { it[BIOMETRIC_LOCK_ENABLED] = enabled }
    }

    suspend fun saveProfileJson(json: String) {
        dataStore.edit { it[PROFILE_JSON] = json }
    }

    suspend fun saveQuarantineJson(json: String) {
        dataStore.edit { it[QUARANTINE_JSON] = json }
    }

    suspend fun saveNetworkProfilesJson(json: String) {
        dataStore.edit { it[NETWORK_PROFILES_JSON] = json }
    }

    suspend fun saveSyncMetaJson(json: String) {
        dataStore.edit { it[SYNC_META_JSON] = json }
    }

    suspend fun saveLastSrsUpdate(epochMs: Long) {
        dataStore.edit { it[LAST_SRS_UPDATE] = epochMs }
    }

    companion object {
        private val PROFILE_JSON = stringPreferencesKey("profile_json")
        private val QUARANTINE_JSON = stringPreferencesKey("quarantine_json")
        private val NETWORK_PROFILES_JSON = stringPreferencesKey("network_profiles_json")
        private val SYNC_META_JSON = stringPreferencesKey("sync_meta_json")
        private val LAST_SRS_UPDATE = longPreferencesKey("last_srs_update_epoch_ms")
        private val BIOMETRIC_LOCK_ENABLED = booleanPreferencesKey("biometric_lock_enabled")
    }
}
