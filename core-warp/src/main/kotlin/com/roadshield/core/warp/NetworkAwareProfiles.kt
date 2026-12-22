package com.roadshield.core.warp

import com.roadshield.core.network.model.AmneziaPreset
import com.roadshield.core.network.model.OutboundChannel
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class NetworkProfileRecord(
    val key: String,
    val kind: String,
    val bestChannel: String,
    val endpoint: String? = null,
    val endpointPort: Int? = null,
    val preset: AmneziaPreset? = null,
    val udpBlocked: Boolean = false,
    val updatedAtMs: Long = 0,
)

/**
 * Network-Aware Profiles (ТЗ §3.3): remembers the most stable channel/preset/endpoint per
 * Wi-Fi SSID or mobile operator MCC/MNC. When UDP is known to be blocked the profile starts
 * directly with Cloudflare Worker (TCP/443) without waiting for the WARP timeout.
 */
class NetworkAwareProfiles(
    initial: List<NetworkProfileRecord> = emptyList(),
    private val json: Json = Json { ignoreUnknownKeys = true },
) {
    private val records = LinkedHashMap<String, NetworkProfileRecord>()

    init {
        initial.forEach { records[it.key] = it }
    }

    fun recordWifi(
        ssid: String,
        channel: OutboundChannel,
        endpoint: String? = null,
        endpointPort: Int? = null,
        preset: AmneziaPreset? = null,
        udpBlocked: Boolean = false,
        nowMs: Long,
    ): NetworkProfileRecord =
        record(
            key = wifiKey(ssid),
            kind = KIND_WIFI,
            channel = channel,
            endpoint = endpoint,
            endpointPort = endpointPort,
            preset = preset,
            udpBlocked = udpBlocked,
            nowMs = nowMs,
        )

    fun recordMobile(
        mccMnc: String,
        channel: OutboundChannel,
        endpoint: String? = null,
        endpointPort: Int? = null,
        preset: AmneziaPreset? = null,
        udpBlocked: Boolean = false,
        nowMs: Long,
    ): NetworkProfileRecord =
        record(
            key = mobileKey(mccMnc),
            kind = KIND_MOBILE,
            channel = channel,
            endpoint = endpoint,
            endpointPort = endpointPort,
            preset = preset,
            udpBlocked = udpBlocked,
            nowMs = nowMs,
        )

    private fun record(
        key: String,
        kind: String,
        channel: OutboundChannel,
        endpoint: String?,
        endpointPort: Int?,
        preset: AmneziaPreset?,
        udpBlocked: Boolean,
        nowMs: Long,
    ): NetworkProfileRecord {
        require(key.isNotBlank()) { "Network profile key must not be blank" }
        val record =
            NetworkProfileRecord(
                key = key,
                kind = kind,
                bestChannel = channel.outboundTag,
                endpoint = endpoint,
                endpointPort = endpointPort,
                preset = preset,
                udpBlocked = udpBlocked,
                updatedAtMs = nowMs,
            )
        records[key] = record
        return record
    }

    fun findWifi(ssid: String): NetworkProfileRecord? = records[wifiKey(ssid)]

    fun findMobile(mccMnc: String): NetworkProfileRecord? = records[mobileKey(mccMnc)]

    /** True when this network is known to block UDP and the app should start with Worker. */
    fun shouldStartWithWorker(key: String): Boolean = records[key]?.udpBlocked == true

    fun isKnown(key: String): Boolean = records.containsKey(key)

    /** A new unfamiliar Wi-Fi network should suggest / activate "All traffic" mode. */
    fun shouldSuggestFullTunnelForNewWifi(ssid: String): Boolean = findWifi(ssid) == null

    fun activeRecords(): List<NetworkProfileRecord> = records.values.toList()

    fun clear(key: String) {
        records.remove(key)
    }

    fun clearAll() {
        records.clear()
    }

    fun exportJson(): String = json.encodeToString(Snapshot(records.values.toList()))

    fun importJson(payload: String) {
        val snapshot = runCatching { json.decodeFromString<Snapshot>(payload) }.getOrNull() ?: return
        records.clear()
        snapshot.records.forEach { records[it.key] = it }
    }

    @Serializable
    private data class Snapshot(
        val records: List<NetworkProfileRecord>,
    )

    companion object {
        const val KIND_WIFI = "wifi"
        const val KIND_MOBILE = "mobile"

        fun wifiKey(ssid: String): String = "$KIND_WIFI:${ssid.trim()}"

        fun mobileKey(mccMnc: String): String = "$KIND_MOBILE:${mccMnc.trim()}"
    }
}
