package com.roadshield.app.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.roadshield.app.BuildConfig
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

@Serializable
data class UpdateManifest(
    val versionCode: Int,
    val versionName: String,
    val apkUrl: String,
    val sha256: String,
    val sizeBytes: Long,
    val notes: String = "",
    val publishedAt: String = "",
)

sealed class UpdateState {
    data object Idle : UpdateState()

    data object Checking : UpdateState()

    data class UpToDate(
        val versionName: String,
    ) : UpdateState()

    data class Available(
        val versionName: String,
        val notes: String,
    ) : UpdateState()

    data class Downloading(
        val versionName: String,
        val percent: Int,
    ) : UpdateState()

    data class Ready(
        val versionName: String,
        val filePath: String,
    ) : UpdateState()

    data class Error(
        val message: String,
    ) : UpdateState()
}

internal class UpdateValidationException(
    message: String,
) : Exception(message)

/**
 * Strict parser/validator for the update manifest served by the mirror.
 * Unknown JSON fields are rejected; error messages never echo untrusted values.
 */
object UpdateManifestCodec {
    const val MAX_MANIFEST_BYTES: Int = 64 * 1024
    const val MAX_APK_BYTES: Long = 150L * 1024 * 1024
    const val MAX_NOTES_LENGTH: Int = 2000
    const val MAX_VERSION_NAME_LENGTH: Int = 64
    private const val MAX_APK_URL_LENGTH: Int = 512
    private const val MAX_PUBLISHED_AT_LENGTH: Int = 64
    private val sha256Regex = Regex("^[0-9a-f]{64}$")
    private val json =
        Json {
            ignoreUnknownKeys = false
            isLenient = false
        }

    fun parse(bytes: ByteArray): UpdateManifest {
        if (bytes.isEmpty()) throw UpdateValidationException("Пустой манифест обновления")
        if (bytes.size > MAX_MANIFEST_BYTES) {
            throw UpdateValidationException("Манифест обновления слишком большой")
        }
        val manifest =
            try {
                json.decodeFromString(UpdateManifest.serializer(), bytes.decodeToString())
            } catch (_: Exception) {
                throw UpdateValidationException("Некорректный JSON манифеста обновления")
            }
        return validate(manifest)
    }

    fun validate(manifest: UpdateManifest): UpdateManifest {
        if (manifest.versionCode < 1) {
            throw UpdateValidationException("Некорректный versionCode обновления")
        }
        val versionName = manifest.versionName
        if (versionName.isBlank() ||
            versionName.length > MAX_VERSION_NAME_LENGTH ||
            versionName.any { it.isISOControl() }
        ) {
            throw UpdateValidationException("Некорректное имя версии обновления")
        }
        val apkUrl = validateApkUrl(manifest.apkUrl)
        val sha256 =
            normalizeSha256(manifest.sha256)
                ?: throw UpdateValidationException("Некорректная контрольная сумма SHA-256 обновления")
        if (!isAllowedSize(manifest.sizeBytes)) {
            throw UpdateValidationException("Некорректный размер обновления")
        }
        if (manifest.notes.length > MAX_NOTES_LENGTH) {
            throw UpdateValidationException("Слишком длинное описание обновления")
        }
        if (manifest.publishedAt.length > MAX_PUBLISHED_AT_LENGTH ||
            manifest.publishedAt.any { it.isISOControl() }
        ) {
            throw UpdateValidationException("Некорректная дата публикации обновления")
        }
        return manifest.copy(
            versionName = versionName,
            apkUrl = apkUrl.toString(),
            sha256 = sha256,
        )
    }

    internal fun normalizeSha256(raw: String): String? =
        raw
            .trim()
            .lowercase()
            .takeIf { sha256Regex.matches(it) }

    internal fun isAllowedSize(sizeBytes: Long): Boolean = sizeBytes in 1L..MAX_APK_BYTES

    private fun validateApkUrl(raw: String) =
        try {
            if (raw.isBlank() || raw.length > MAX_APK_URL_LENGTH) {
                throw UpdateValidationException("Некорректная ссылка на APK обновления")
            }
            val parsed =
                raw.toHttpUrlOrNull()
                    ?: throw UpdateValidationException("Некорректная ссылка на APK обновления")
            // HTTPS-only protects the download from cleartext tampering. Any HTTPS host is allowed
            // for mirror/CDN portability; the APK itself is verified against the manifest SHA-256.
            if (parsed.scheme != "https") {
                throw UpdateValidationException("Ссылка на APK обновления должна использовать HTTPS")
            }
            if (parsed.host.isBlank() || parsed.username.isNotEmpty() || parsed.password.isNotEmpty()) {
                throw UpdateValidationException("Некорректная ссылка на APK обновления")
            }
            parsed
        } catch (error: UpdateValidationException) {
            throw error
        } catch (_: IllegalArgumentException) {
            throw UpdateValidationException("Некорректная ссылка на APK обновления")
        }
}

internal object UpdateDownloader {
    private const val BUFFER_SIZE: Int = 8 * 1024
    private const val PROGRESS_STEP_BYTES: Long = 256L * 1024
    private const val INVALID_SERVER_RESPONSE: String = "Сервер обновлений вернул некорректный ответ"

    private sealed interface AttemptOutcome {
        data object Completed : AttemptOutcome

        data class Retry(
            val message: String,
        ) : AttemptOutcome

        data class Fatal(
            val message: String,
        ) : AttemptOutcome
    }

    private data class ContentRange(
        val start: Long,
        val end: Long,
        val total: Long,
    )

    /**
     * Downloads the APK described by an already validated manifest into [directory].
     * Emits `Downloading` progress and returns `Ready` or `Error`. Transient failures
     * (network errors, HTTP 429/5xx) are retried up to [maxAttempts] with linear backoff
     * (`retryDelayMs * attempt`), resuming from the existing `.part` file via HTTP Range.
     * The `.part` file is removed on final failure.
     */
    fun downloadToDirectory(
        httpClient: OkHttpClient,
        manifest: UpdateManifest,
        directory: File,
        maxAttempts: Int = 3,
        retryDelayMs: Long = 300,
        sleepMs: (Long) -> Unit = { delayMs -> Thread.sleep(delayMs) },
        onState: (UpdateState) -> Unit,
    ): UpdateState {
        val versionName = manifest.versionName
        if (manifest.versionCode < 1 || versionName.isBlank() || versionName.length > UpdateManifestCodec.MAX_VERSION_NAME_LENGTH) {
            return UpdateState.Error("Некорректное описание обновления")
        }
        val expectedSha =
            UpdateManifestCodec.normalizeSha256(manifest.sha256)
                ?: return UpdateState.Error("Некорректная контрольная сумма обновления")
        if (!UpdateManifestCodec.isAllowedSize(manifest.sizeBytes)) {
            return UpdateState.Error("Некорректный размер обновления")
        }
        val target = File(directory, "roadshield-${manifest.versionCode}.apk")
        val partFile = File(directory, "${target.name}.part")
        val baseRequest =
            try {
                Request
                    .Builder()
                    .url(manifest.apkUrl)
                    .get()
                    .build()
            } catch (_: IllegalArgumentException) {
                return UpdateState.Error("Некорректная ссылка на APK обновления")
            }
        try {
            if (!directory.isDirectory && !directory.mkdirs()) {
                return UpdateState.Error("Не удалось создать каталог обновлений")
            }
            val attempts = maxAttempts.coerceAtLeast(1)
            val baseDelayMs = retryDelayMs.coerceAtLeast(0L)
            var attempt = 1
            while (attempt <= attempts) {
                val existing = currentPartLength(partFile, manifest.sizeBytes)
                if (existing == manifest.sizeBytes) break
                val request =
                    if (existing > 0) {
                        baseRequest.newBuilder().header("Range", "bytes=$existing-").build()
                    } else {
                        baseRequest
                    }
                when (val outcome = performAttempt(httpClient, request, manifest, partFile, existing, versionName, onState)) {
                    AttemptOutcome.Completed -> break
                    is AttemptOutcome.Fatal -> {
                        runCatching { partFile.delete() }
                        return UpdateState.Error(outcome.message)
                    }
                    is AttemptOutcome.Retry -> {
                        if (attempt >= attempts) {
                            runCatching { partFile.delete() }
                            return UpdateState.Error(outcome.message)
                        }
                        sleepMs(baseDelayMs * attempt)
                        attempt += 1
                    }
                }
            }
            if (!partFile.isFile || partFile.length() != manifest.sizeBytes) {
                throw UpdateDownloadException("Размер скачанного APK не совпадает с манифестом")
            }
            val actualSha = sha256OfFile(partFile)
            if (!MessageDigest.isEqual(expectedSha.toByteArray(Charsets.UTF_8), actualSha.toByteArray(Charsets.UTF_8))) {
                throw UpdateDownloadException("Контрольная сумма SHA-256 скачанного APK не совпадает")
            }
            onState(UpdateState.Downloading(versionName, 100))
            if (target.exists() && !target.delete()) {
                throw UpdateDownloadException("Не удалось заменить предыдущую загрузку")
            }
            if (!partFile.renameTo(target)) {
                throw UpdateDownloadException("Не удалось сохранить скачанный APK")
            }
            directory.listFiles()?.forEach { file ->
                if (file.isFile && file.name != target.name) {
                    runCatching { file.delete() }
                }
            }
            return UpdateState.Ready(versionName, target.absolutePath)
        } catch (error: UpdateDownloadException) {
            runCatching { partFile.delete() }
            return UpdateState.Error(error.message ?: "Ошибка загрузки обновления")
        } catch (_: IOException) {
            runCatching { partFile.delete() }
            return UpdateState.Error("Ошибка сети при загрузке обновления")
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            runCatching { partFile.delete() }
            return UpdateState.Error("Не удалось загрузить обновление")
        } catch (_: Exception) {
            runCatching { partFile.delete() }
            return UpdateState.Error("Не удалось загрузить обновление")
        }
    }

    private fun currentPartLength(
        partFile: File,
        sizeBytes: Long,
    ): Long {
        if (!partFile.exists()) return 0L
        if (!partFile.isFile) {
            runCatching { partFile.deleteRecursively() }
            return 0L
        }
        val length = partFile.length()
        if (length > sizeBytes || length > UpdateManifestCodec.MAX_APK_BYTES) {
            runCatching { partFile.delete() }
            return 0L
        }
        return length
    }

    private fun performAttempt(
        httpClient: OkHttpClient,
        request: Request,
        manifest: UpdateManifest,
        partFile: File,
        existing: Long,
        versionName: String,
        onState: (UpdateState) -> Unit,
    ): AttemptOutcome =
        try {
            httpClient.newCall(request).execute().use { response ->
                when {
                    response.code == 206 -> handlePartialResponse(response, manifest, partFile, existing, versionName, onState)
                    response.code == 200 -> handleFullResponse(response, manifest, partFile, versionName, onState)
                    response.code == 416 -> {
                        if (partFile.isFile && partFile.length() == manifest.sizeBytes) {
                            AttemptOutcome.Completed
                        } else {
                            runCatching { partFile.delete() }
                            AttemptOutcome.Retry("Сервер обновлений вернул HTTP 416")
                        }
                    }
                    response.code == 429 || response.code in 500..599 ->
                        AttemptOutcome.Retry("Сервер обновлений вернул HTTP ${response.code}")
                    else -> AttemptOutcome.Fatal("Сервер обновлений вернул HTTP ${response.code}")
                }
            }
        } catch (error: UpdateDownloadException) {
            AttemptOutcome.Fatal(error.message ?: "Ошибка загрузки обновления")
        } catch (_: IOException) {
            AttemptOutcome.Retry("Ошибка сети при загрузке обновления")
        } catch (_: Exception) {
            AttemptOutcome.Fatal("Не удалось загрузить обновление")
        }

    private fun handleFullResponse(
        response: Response,
        manifest: UpdateManifest,
        partFile: File,
        versionName: String,
        onState: (UpdateState) -> Unit,
    ): AttemptOutcome {
        val body = response.body ?: return AttemptOutcome.Fatal("Пустой ответ сервера обновлений")
        val contentLength = body.contentLength()
        if (contentLength > 0 && contentLength > manifest.sizeBytes) {
            return AttemptOutcome.Fatal("Размер APK в ответе превышает размер из манифеста")
        }
        onState(UpdateState.Downloading(versionName, 0))
        streamBody(
            body = body,
            partFile = partFile,
            append = false,
            startOffset = 0L,
            manifest = manifest,
            versionName = versionName,
            maxTotalBytes = manifest.sizeBytes,
            onState = onState,
        )
        return AttemptOutcome.Completed
    }

    private fun handlePartialResponse(
        response: Response,
        manifest: UpdateManifest,
        partFile: File,
        existing: Long,
        versionName: String,
        onState: (UpdateState) -> Unit,
    ): AttemptOutcome {
        if (existing <= 0L) {
            return AttemptOutcome.Fatal(INVALID_SERVER_RESPONSE)
        }
        if (!partFile.isFile || partFile.length() != existing) {
            return AttemptOutcome.Fatal(INVALID_SERVER_RESPONSE)
        }
        val range =
            parseContentRange(response.header("Content-Range"))
                ?: return AttemptOutcome.Fatal(INVALID_SERVER_RESPONSE)
        if (range.start != existing || range.total != manifest.sizeBytes) {
            return AttemptOutcome.Fatal(INVALID_SERVER_RESPONSE)
        }
        val body = response.body ?: return AttemptOutcome.Fatal("Пустой ответ сервера обновлений")
        val expectedBytes = range.end - range.start + 1L
        val contentLength = body.contentLength()
        if (contentLength >= 0L && contentLength != expectedBytes) {
            return AttemptOutcome.Fatal(INVALID_SERVER_RESPONSE)
        }
        val initialPercent = ((existing * 100) / manifest.sizeBytes).toInt().coerceIn(0, 100)
        onState(UpdateState.Downloading(versionName, initialPercent))
        streamBody(
            body = body,
            partFile = partFile,
            append = true,
            startOffset = existing,
            manifest = manifest,
            versionName = versionName,
            maxTotalBytes = range.end + 1L,
            onState = onState,
        )
        return AttemptOutcome.Completed
    }

    private fun streamBody(
        body: ResponseBody,
        partFile: File,
        append: Boolean,
        startOffset: Long,
        manifest: UpdateManifest,
        versionName: String,
        maxTotalBytes: Long,
        onState: (UpdateState) -> Unit,
    ) {
        var totalBytes = startOffset
        var lastProgressBytes = startOffset
        body.byteStream().use { input ->
            FileOutputStream(partFile, append).use { output ->
                val buffer = ByteArray(BUFFER_SIZE)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    totalBytes += read
                    if (totalBytes > manifest.sizeBytes || totalBytes > UpdateManifestCodec.MAX_APK_BYTES) {
                        throw UpdateDownloadException("Размер скачанного APK превышает допустимый")
                    }
                    if (totalBytes > maxTotalBytes) {
                        throw UpdateDownloadException(INVALID_SERVER_RESPONSE)
                    }
                    output.write(buffer, 0, read)
                    if (totalBytes - lastProgressBytes >= PROGRESS_STEP_BYTES) {
                        lastProgressBytes = totalBytes
                        val percent = ((totalBytes * 100) / manifest.sizeBytes).toInt().coerceIn(0, 100)
                        onState(UpdateState.Downloading(versionName, percent))
                    }
                }
                output.flush()
            }
        }
    }

    private fun parseContentRange(header: String?): ContentRange? {
        if (header == null) return null
        val trimmed = header.trim()
        if (!trimmed.startsWith("bytes ", ignoreCase = true)) return null
        val spec = trimmed.substring(6).trim()
        val slash = spec.indexOf('/')
        if (slash <= 0 || slash != spec.lastIndexOf('/')) return null
        val rangePart = spec.substring(0, slash)
        val totalPart = spec.substring(slash + 1)
        val dash = rangePart.indexOf('-')
        if (dash <= 0 || dash != rangePart.lastIndexOf('-')) return null
        val start = rangePart.substring(0, dash).parseNonNegativeLong() ?: return null
        val end = rangePart.substring(dash + 1).parseNonNegativeLong() ?: return null
        val total = totalPart.parseNonNegativeLong() ?: return null
        if (end < start || total <= 0L || end >= total) return null
        return ContentRange(start, end, total)
    }

    private fun String.parseNonNegativeLong(): Long? {
        if (isEmpty() || length > 19 || any { it !in '0'..'9' }) return null
        return toLongOrNull()
    }

    private fun sha256OfFile(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(BUFFER_SIZE)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().toHexLower()
    }

    private fun ByteArray.toHexLower(): String = joinToString("") { byte -> (byte.toInt() and 0xFF).toString(16).padStart(2, '0') }
}

private class UpdateDownloadException(
    message: String,
) : Exception(message)

internal fun decideUpdate(
    manifest: UpdateManifest,
    currentVersionCode: Int,
): UpdateState =
    if (manifest.versionCode <= currentVersionCode) {
        UpdateState.UpToDate(manifest.versionName)
    } else {
        UpdateState.Available(manifest.versionName, manifest.notes)
    }

internal fun runUpdateFlow(
    currentVersionCode: Int,
    fetchManifest: () -> UpdateManifest,
    download: (UpdateManifest, (UpdateState) -> Unit) -> UpdateState,
    onState: (UpdateState) -> Unit,
): UpdateState {
    onState(UpdateState.Checking)
    val manifest =
        try {
            fetchManifest()
        } catch (error: UpdateValidationException) {
            val failed = UpdateState.Error(error.message ?: "Ошибка проверки обновления")
            onState(failed)
            return failed
        } catch (_: Exception) {
            val failed = UpdateState.Error("Не удалось проверить обновление")
            onState(failed)
            return failed
        }
    val decision = decideUpdate(manifest, currentVersionCode)
    onState(decision)
    if (decision !is UpdateState.Available) return decision
    val result =
        try {
            download(manifest, onState)
        } catch (error: UpdateValidationException) {
            UpdateState.Error(error.message ?: "Ошибка загрузки обновления")
        } catch (_: Exception) {
            UpdateState.Error("Не удалось загрузить обновление")
        }
    onState(result)
    return result
}

internal fun fetchUpdateManifest(
    httpClient: OkHttpClient,
    manifestUrl: String,
): UpdateManifest {
    val url =
        manifestUrl.toHttpUrlOrNull()
            ?: throw UpdateValidationException("Некорректный адрес зеркала обновлений")
    if (url.scheme != "https" && url.scheme != "http") {
        throw UpdateValidationException("Некорректный адрес зеркала обновлений")
    }
    val request =
        Request
            .Builder()
            .url(url)
            .get()
            .build()
    try {
        httpClient.newCall(request).execute().use { response ->
            if (response.code != 200) {
                throw UpdateValidationException("Сервер обновлений вернул HTTP ${response.code}")
            }
            val body = response.body ?: throw UpdateValidationException("Пустой ответ сервера обновлений")
            val contentLength = body.contentLength()
            if (contentLength > UpdateManifestCodec.MAX_MANIFEST_BYTES) {
                throw UpdateValidationException("Манифест обновления слишком большой")
            }
            val bytes =
                body.byteStream().use { input ->
                    val output = ByteArrayOutputStream()
                    val buffer = ByteArray(8 * 1024)
                    var total = 0
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        total += read
                        if (total > UpdateManifestCodec.MAX_MANIFEST_BYTES) {
                            throw UpdateValidationException("Манифест обновления слишком большой")
                        }
                        output.write(buffer, 0, read)
                    }
                    output.toByteArray()
                }
            return UpdateManifestCodec.parse(bytes)
        }
    } catch (error: UpdateValidationException) {
        throw error
    } catch (_: IOException) {
        throw UpdateValidationException("Нет связи с сервером обновлений")
    }
}

internal fun fetchUpdateManifestWithFallback(
    httpClient: OkHttpClient,
    manifestUrls: List<String>,
): UpdateManifest {
    var lastError: UpdateValidationException? = null
    for (candidate in manifestUrls) {
        if (candidate.isBlank()) continue
        try {
            return fetchUpdateManifest(httpClient, candidate)
        } catch (err: UpdateValidationException) {
            lastError = err
        }
    }
    throw lastError ?: UpdateValidationException("Нет доступных зеркал обновлений")
}

class UpdateManager(
    private val context: Context,
    private val manifestUrl: String = DEFAULT_MANIFEST_URL,
    private val fallbackManifestUrls: List<String> = DEFAULT_FALLBACK_MANIFEST_URLS,
    private val httpClient: OkHttpClient = defaultHttpClient(),
    private val currentVersionCode: Int = BuildConfig.VERSION_CODE,
    @Suppress("unused")
    private val currentVersionName: String = BuildConfig.VERSION_NAME,
) {
    fun checkAndDownload(onState: (UpdateState) -> Unit): UpdateState {
        val directory = File(context.filesDir, UPDATES_DIR_NAME)
        val urls = (listOf(manifestUrl) + fallbackManifestUrls).distinct()
        return runUpdateFlow(
            currentVersionCode = currentVersionCode,
            fetchManifest = { fetchUpdateManifestWithFallback(httpClient, urls) },
            download = { manifest, emit ->
                UpdateDownloader.downloadToDirectory(httpClient, manifest, directory, onState = emit)
            },
            onState = onState,
        )
    }

    companion object {
        const val DEFAULT_MANIFEST_URL: String =
            "https://roadshield-updates.roadshield-worker.workers.dev/updates/latest.json"
        val DEFAULT_FALLBACK_MANIFEST_URLS: List<String> =
            listOf(
                "https://roadshield-updates.roadshield-a14334134.workers.dev/updates/latest.json",
                "https://roadshield-relay.roadshield-a14334134.workers.dev/updates/latest.json",
            )
        const val UPDATES_DIR_NAME: String = "updates"

        private fun defaultHttpClient(): OkHttpClient =
            OkHttpClient
                .Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(60, TimeUnit.SECONDS)
                .build()
    }
}

object UpdateInstaller {
    fun canInstall(context: Context): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.packageManager.canRequestPackageInstalls()
        } else {
            true
        }

    fun openUnknownSourcesSettings(context: Context) {
        val intent =
            Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { context.startActivity(intent) }
    }

    fun install(
        context: Context,
        filePath: String,
    ): Boolean {
        val file = File(filePath)
        if (!file.isFile) return false
        if (!canInstall(context)) {
            openUnknownSourcesSettings(context)
            return false
        }
        return try {
            val uri =
                FileProvider.getUriForFile(
                    context,
                    "${context.packageName}.updates",
                    file,
                )
            val intent =
                Intent(Intent.ACTION_VIEW)
                    .setDataAndType(uri, "application/vnd.android.package-archive")
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            true
        } catch (_: Exception) {
            false
        }
    }
}
