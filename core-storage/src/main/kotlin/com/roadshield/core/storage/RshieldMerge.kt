package com.roadshield.core.storage

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

@Serializable
data class SyncRecord(
    val key: String,
    val value: JsonElement,
    @SerialName("updated_at") val updatedAt: Long,
)

/**
 * Two-way Local-First Sync merge by timestamp (Android <-> Windows):
 * for every key the record with the newest updatedAt wins; ties keep the local record.
 * Wire format matches desktop/src-tauri/src/sync.rs (`key`, `value`, `updated_at`).
 */
object RshieldMerge {
    fun merge(
        local: List<SyncRecord>,
        remote: List<SyncRecord>,
    ): List<SyncRecord> {
        val byKey = LinkedHashMap<String, SyncRecord>()
        local.forEach { byKey[it.key] = it }
        remote.forEach { incoming ->
            val existing = byKey[incoming.key]
            if (existing == null || incoming.updatedAt > existing.updatedAt) {
                byKey[incoming.key] = incoming
            }
        }
        return byKey.values.sortedBy { it.key }
    }

    fun encode(records: List<SyncRecord>): String {
        val array =
            JsonArray(
                records.map { record ->
                    JsonObject(
                        mapOf(
                            "key" to JsonPrimitive(record.key),
                            "value" to record.value,
                            "updated_at" to JsonPrimitive(record.updatedAt),
                        ),
                    )
                },
            )
        return array.toString()
    }

    fun decode(json: String): List<SyncRecord> =
        kotlinx.serialization.json.Json.parseToJsonElement(json).jsonArray.map { element ->
            val obj = element.jsonObject
            val updatedElement = obj["updated_at"] ?: obj["updatedAt"] ?: error("missing updated_at")
            SyncRecord(
                key = obj.getValue("key").jsonPrimitive.content,
                value = obj.getValue("value"),
                updatedAt = updatedElement.jsonPrimitive.content.toLong(),
            )
        }
}
