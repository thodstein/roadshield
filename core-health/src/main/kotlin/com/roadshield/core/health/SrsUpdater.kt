package com.roadshield.core.health

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

object Sha256 {
    fun hex(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    fun file(file: File): String = hex(file.readBytes())
}

data class SrsArtifact(
    val tag: String,
    val fileName: String,
    val urls: List<String>,
    val sha256: String,
)

data class SrsUpdateResult(
    val updatedTags: List<String>,
    val failedTags: List<String>,
    val lastUpdatedEpochMs: Long,
)

/** Fetches a remote .srs artifact; production implementation MUST use the active tunnel HTTP client. */
fun interface SrsFetcher {
    fun fetch(url: String): ByteArray
}

/**
 * Updates bundled .srs rule sets strictly through the active tunnel (fetcher is tunnel-bound),
 * verifies SHA-256, replaces files atomically and restores the previous file on any failure.
 */
class SrsUpdater(
    private val targetDir: File,
    private val fetcher: SrsFetcher,
    private val clockMs: () -> Long = System::currentTimeMillis,
) {
    fun update(artifacts: List<SrsArtifact>): SrsUpdateResult {
        if (!targetDir.exists() && !targetDir.mkdirs()) {
            return SrsUpdateResult(emptyList(), artifacts.map { it.tag }, 0L)
        }
        val updated = mutableListOf<String>()
        val failed = mutableListOf<String>()
        for (artifact in artifacts) {
            if (!isSafeFileName(artifact.fileName) || !artifact.fileName.endsWith(".srs")) {
                failed += artifact.tag
                continue
            }
            if (artifact.urls.isEmpty()) {
                failed += artifact.tag
                continue
            }
            val target = File(targetDir, artifact.fileName)
            val previous = if (target.exists()) target.readBytes() else null
            var applied = false
            for (url in artifact.urls) {
                val downloaded = runCatching { fetcher.fetch(url) }.getOrNull() ?: continue
                if (!Sha256.hex(downloaded).equals(artifact.sha256.trim(), ignoreCase = true)) {
                    continue
                }
                if (writeAtomically(target, downloaded)) {
                    applied = true
                    break
                }
            }
            if (applied) {
                updated += artifact.tag
            } else {
                restore(target, previous)
                failed += artifact.tag
            }
        }
        val timestamp = if (updated.isNotEmpty()) clockMs() else 0L
        return SrsUpdateResult(updatedTags = updated, failedTags = failed, lastUpdatedEpochMs = timestamp)
    }

    private fun writeAtomically(
        target: File,
        bytes: ByteArray,
    ): Boolean {
        val tmp = File(targetDir, ".${target.name}.tmp")
        return try {
            tmp.writeBytes(bytes)
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: IOException) {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            true
        } catch (_: Exception) {
            runCatching { tmp.delete() }
            false
        }
    }

    private fun restore(
        target: File,
        previous: ByteArray?,
    ) {
        runCatching {
            if (previous == null) {
                if (target.exists() && target.isFile) target.delete()
            } else {
                target.writeBytes(previous)
            }
        }
    }

    companion object {
        fun isSafeFileName(name: String): Boolean =
            name.isNotBlank() && !name.contains('/') && !name.contains('\\') && !name.contains("..") && !name.startsWith(".")

        /** Baseline bundled artifacts (SHA-256 values are updated when the rule bases are refreshed). */
        val DEFAULT_ARTIFACTS: List<String> =
            listOf(
                "rs-telegram.srs",
                "rs-anthropic.srs",
                "rs-openai.srs",
                "rs-google-ai.srs",
                "rs-youtube.srs",
                "rs-ads-block.srs",
            )
    }
}
