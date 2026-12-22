package com.roadshield.app.data

import android.content.Context
import com.roadshield.core.health.Sha256
import com.roadshield.core.health.SrsArtifact
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File

@Serializable
data class SrsManifestEntry(
    val tag: String,
    val fileName: String,
    val urls: List<String>,
    val sha256: String,
    val size: Long = 0,
)

@Serializable
data class SrsManifest(
    val version: Int = 1,
    val generatedAt: String = "",
    val source: String = "",
    val artifacts: List<SrsManifestEntry> = emptyList(),
)

/**
 * Bundled sing-box rule sets (.srs, SagerNet/sing-geosite) with pinned SHA-256 manifest.
 * On connect the bundled files are materialized into filesDir/rules/ where the generated
 * config expects `./rules/rs-*.srs`.
 */
object RuleSetAssets {
    private val json = Json { ignoreUnknownKeys = true }

    fun loadManifest(context: Context): SrsManifest? =
        runCatching {
            context.assets.open("srs-manifest.json").use { stream ->
                json.decodeFromString(SrsManifest.serializer(), stream.readBytes().toString(Charsets.UTF_8))
            }
        }.getOrNull()

    fun artifacts(context: Context): List<SrsArtifact> {
        val manifest = loadManifest(context) ?: return emptyList()
        return manifest.artifacts.map { entry ->
            SrsArtifact(
                tag = entry.tag,
                fileName = entry.fileName,
                urls = entry.urls,
                sha256 = entry.sha256,
            )
        }
    }

    /**
     * Copies bundled rule sets into filesDir/rules/, verifying SHA-256 against the manifest.
     * Returns the number of valid rule-set files available on disk.
     */
    fun ensureBundledRules(context: Context): Int {
        val manifest = loadManifest(context) ?: return 0
        val targetDir = File(context.filesDir, "rules").apply { mkdirs() }
        var available = 0
        for (entry in manifest.artifacts) {
            val target = File(targetDir, entry.fileName)
            val validOnDisk = target.exists() && Sha256.file(target).equals(entry.sha256, ignoreCase = true)
            if (validOnDisk) {
                available++
                continue
            }
            val copied =
                runCatching {
                    context.assets.open("rules/${entry.fileName}").use { input ->
                        target.writeBytes(input.readBytes())
                    }
                    Sha256.file(target).equals(entry.sha256, ignoreCase = true)
                }.getOrDefault(false)
            if (copied) {
                available++
            } else if (target.exists()) {
                target.delete()
            }
        }
        return available
    }
}
