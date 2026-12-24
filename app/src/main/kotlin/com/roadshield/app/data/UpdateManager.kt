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

    /**
     * Downloads the APK described by an already validated manifest into [directory].
     * Emits `Downloading` progress and returns `Ready` or `Error`; partial files are removed.
     */
    fun downloadToDirectory(
        httpClient: OkHttpClient,
        manifest: UpdateManifest,
        directory: File,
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
        val request =
            try {
                Request
                    .Builder()
                    .url(manifest.apkUrl)
                    .get()
                    .build()
            } catch (_: IllegalArgumentException) {
                return UpdateState.Error("Некорректная ссылка на APK обновления")
            }
        val digest = MessageDigest.getInstance("SHA-256")
        var totalBytes = 0L
        var lastProgressBytes = 0L
        try {
            if (!directory.isDirectory && !directory.mkdirs()) {
                return UpdateState.Error("Не удалось создать каталог обновлений")
            }
            runCatching { if (partFile.exists()) partFile.delete() }
            httpClient.newCall(request).execute().use { response ->
                if (response.code != 200) {
                    return UpdateState.Error("Сервер обновлений вернул HTTP ${response.code}")
                }
                val body = response.body ?: return UpdateState.Error("Пустой ответ сервера обновлений")
                val contentLength = body.contentLength()
                if (contentLength > 0 && contentLength > manifest.sizeBytes) {
                    return UpdateState.Error("Размер APK в ответе превышает размер из манифеста")
                }
                onState(UpdateState.Downloading(versionName, 0))
                body.byteStream().use { input ->
                    FileOutputStream(partFile).use { output ->
                        val buffer = ByteArray(BUFFER_SIZE)
                        while (true) {
                            val read = input.read(buffer)
                            if (read < 0) break
                            totalBytes += read
                            if (totalBytes > manifest.sizeBytes || totalBytes > UpdateManifestCodec.MAX_APK_BYTES) {
                                throw UpdateDownloadException("Размер скачанного APK превышает допустимый")
                            }
                            output.write(buffer, 0, read)
                            digest.update(buffer, 0, read)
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
            if (totalBytes != manifest.sizeBytes || partFile.length() != manifest.sizeBytes) {
                throw UpdateDownloadException("Размер скачанного APK не совпадает с манифестом")
            }
            val actualSha = digest.digest().toHexLower()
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
        } catch (_: Exception) {
            runCatching { partFile.delete() }
            return UpdateState.Error("Не удалось загрузить обновление")
        }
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

class UpdateManager(
    private val context: Context,
    private val manifestUrl: String = DEFAULT_MANIFEST_URL,
    private val httpClient: OkHttpClient = defaultHttpClient(),
    private val currentVersionCode: Int = BuildConfig.VERSION_CODE,
    @Suppress("unused")
    private val currentVersionName: String = BuildConfig.VERSION_NAME,
) {
    fun checkAndDownload(onState: (UpdateState) -> Unit): UpdateState {
        val directory = File(context.filesDir, UPDATES_DIR_NAME)
        return runUpdateFlow(
            currentVersionCode = currentVersionCode,
            fetchManifest = { fetchUpdateManifest(httpClient, manifestUrl) },
            download = { manifest, emit ->
                UpdateDownloader.downloadToDirectory(httpClient, manifest, directory, emit)
            },
            onState = onState,
        )
    }

    companion object {
        const val DEFAULT_MANIFEST_URL: String =
            "https://roadshield-relay.roadshield-a14334134.workers.dev/updates/latest.json"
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
