package com.roadshield.app.vpn

import android.content.Context
import com.roadshield.core.network.model.UsqueConfigValidator
import com.roadshield.core.storage.LogMasker
import com.roadshield.core.storage.SecretKeys
import com.roadshield.core.storage.SecretStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.TimeUnit

data class MasqueStatus(
    val enabled: Boolean = false,
    val registered: Boolean = false,
    val running: Boolean = false,
    val port: Int = 0,
    val lastError: String? = null,
)

/**
 * Runs the bundled `usque` sidecar (Cloudflare WARP MASQUE over TCP/443, P0.2) as a SOCKS5
 * listener on loopback. The executable is shipped as `libusque.so` in `jniLibs/arm64-v8a` and
 * launched from `ApplicationInfo.nativeLibraryDir`, which stays executable for targetSdk 29+.
 *
 * Secrets: the registered usque config (ECDSA key + access token) is stored in Android Keystore
 * via [SecretStore]; a plaintext runtime config exists only while the sidecar process runs.
 */
class UsqueMasqueSidecar(
    context: Context,
    private val secretStore: SecretStore,
    private val log: (String) -> Unit,
) {
    private val appContext = context.applicationContext
    private val workDir = File(appContext.filesDir, "usque")
    private val runtimeConfig = File(workDir, "config.json")
    private val registerConfig = File(workDir, "register.json")
    private val lock = Any()
    private var process: Process? = null
    private var activePort: Int = 0
    private val lastLines = ArrayDeque<String>()

    private val _status = MutableStateFlow(MasqueStatus())
    val status: StateFlow<MasqueStatus> = _status

    private fun safeReadConfig(): String? = runCatching { secretStore.get(SecretKeys.USQUE_CONFIG_JSON) }.getOrNull()

    fun refreshRegistered() {
        val config = safeReadConfig()
        val registered = config != null && UsqueConfigValidator.isValid(config)
        _status.value = _status.value.copy(registered = registered)
    }

    fun setEnabled(enabled: Boolean) {
        _status.value = _status.value.copy(enabled = enabled)
    }

    fun currentPort(): Int {
        val p = process
        return if (p != null && p.isAlive) activePort else 0
    }

    private fun findBinary(): File? {
        val candidates =
            listOf(
                File(appContext.applicationInfo.nativeLibraryDir, "libusque.so"),
                File(appContext.applicationInfo.nativeLibraryDir, "usque"),
            )
        return candidates.firstOrNull { it.isFile && it.canExecute() } ?: candidates.firstOrNull { it.isFile }
    }

    private fun appendOutputLine(line: String) {
        val masked = LogMasker.mask(line.trim())
        if (masked.isEmpty()) return
        synchronized(lastLines) {
            lastLines.addLast(masked)
            while (lastLines.size > 12) lastLines.removeFirst()
        }
        log("masque: $masked")
    }

    private fun drain(proc: Process) {
        val reader =
            Thread {
                runCatching {
                    proc.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { appendOutputLine(it) }
                    }
                }
            }
        reader.isDaemon = true
        reader.start()
    }

    private fun lastErrorLine(): String = synchronized(lastLines) { lastLines.lastOrNull() ?: "нет вывода" }

    private fun clearOutput() {
        synchronized(lastLines) { lastLines.clear() }
    }

    private fun pickFreePort(): Int {
        val preferred = (18100..18140)
        for (port in preferred) {
            val ok =
                runCatching {
                    ServerSocket(port, 1, InetAddress.getByName("127.0.0.1")).use { true }
                }.getOrDefault(false)
            if (ok) return port
        }
        return runCatching { ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort } }
            .getOrDefault(18141)
    }

    /** Registers a fresh WARP account and enrolls a MASQUE device key. Blocking; run on IO. */
    suspend fun register(timeoutMs: Long = 60_000): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                synchronized(lock) {
                    val binary = findBinary() ?: error("usque недоступен для этой архитектуры (только arm64-v8a)")
                    workDir.mkdirs()
                    runCatching { registerConfig.delete() }
                    clearOutput()
                    _status.value = _status.value.copy(lastError = null)
                    val pb =
                        ProcessBuilder(
                            binary.absolutePath,
                            "register",
                            "--accept-tos",
                            "-n",
                            "RoadShield",
                            "-c",
                            registerConfig.absolutePath,
                        ).directory(workDir)
                            .redirectErrorStream(true)
                    val proc = pb.start()
                    drain(proc)
                    val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
                    if (!finished) {
                        proc.destroyForcibly()
                        error("таймаут регистрации MASQUE")
                    }
                    val exit = proc.exitValue()
                    if (exit != 0) error("ошибка регистрации usque (код $exit): ${lastErrorLine()}")
                    val raw = runCatching { registerConfig.readText() }.getOrNull()
                    val problems = UsqueConfigValidator.validate(raw.orEmpty())
                    if (problems.isNotEmpty()) error("некорректный конфиг MASQUE: ${problems.first()}")
                    secretStore.put(SecretKeys.USQUE_CONFIG_JSON, raw!!)
                    _status.value = _status.value.copy(registered = true, lastError = null)
                    log("masque: registered (usque config stored in Keystore)")
                }
                runCatching { registerConfig.delete() }
                Unit
            }.onFailure { err ->
                runCatching { registerConfig.delete() }
                val message = LogMasker.mask(err.message ?: err.javaClass.simpleName)
                _status.value = _status.value.copy(registered = false, lastError = message)
                log("masque: register failed: $message")
            }
        }

    /** Starts the SOCKS5 MASQUE listener and returns its loopback port. Blocking; run on IO. */
    suspend fun start(timeoutMs: Long = 6_000): Result<Int> =
        withContext(Dispatchers.IO) {
            runCatching {
                synchronized(lock) {
                    val existing = process
                    if (existing != null && existing.isAlive && activePort > 0) {
                        return@runCatching activePort
                    }
                    val config = safeReadConfig()
                    val problems = UsqueConfigValidator.validate(config.orEmpty())
                    if (problems.isNotEmpty()) {
                        error("WARP MASQUE не зарегистрирован (${problems.first()})")
                    }
                    val binary = findBinary() ?: error("usque недоступен для этой архитектуры (только arm64-v8a)")
                    workDir.mkdirs()
                    runtimeConfig.writeText(config!!)
                    runCatching {
                        runtimeConfig.setReadable(false, false)
                        runtimeConfig.setReadable(true, true)
                        runtimeConfig.setWritable(false, false)
                        runtimeConfig.setWritable(true, true)
                    }
                    val port = pickFreePort()
                    clearOutput()
                    val pb =
                        ProcessBuilder(
                            binary.absolutePath,
                            "socks",
                            "--http2",
                            "-b",
                            "127.0.0.1",
                            "-p",
                            port.toString(),
                            "-c",
                            runtimeConfig.absolutePath,
                        ).directory(workDir)
                            .redirectErrorStream(true)
                    val proc = pb.start()
                    process = proc
                    activePort = port
                    drain(proc)
                    val deadline = System.currentTimeMillis() + timeoutMs
                    var ready = false
                    while (System.currentTimeMillis() < deadline) {
                        if (!proc.isAlive) {
                            error("usque socks завершился (код ${proc.exitValue()}): ${lastErrorLine()}")
                        }
                        val connected =
                            runCatching {
                                Socket().use { socket ->
                                    socket.connect(InetSocketAddress("127.0.0.1", port), 250)
                                    true
                                }
                            }.getOrDefault(false)
                        if (connected) {
                            ready = true
                            break
                        }
                        Thread.sleep(100)
                    }
                    if (!ready) {
                        proc.destroyForcibly()
                        process = null
                        activePort = 0
                        error("MASQUE SOCKS не поднялся за ${timeoutMs / 1000} с: ${lastErrorLine()}")
                    }
                    _status.value =
                        _status.value.copy(
                            registered = true,
                            running = true,
                            port = port,
                            lastError = null,
                        )
                    log("masque: usque socks listening on 127.0.0.1:$port (http2/TCP 443)")
                    port
                }
            }.onFailure { err ->
                val message = LogMasker.mask(err.message ?: err.javaClass.simpleName)
                process = null
                activePort = 0
                runCatching { runtimeConfig.delete() }
                _status.value = _status.value.copy(running = false, port = 0, lastError = message)
                log("masque: start failed: $message")
            }
        }

    fun stop() {
        synchronized(lock) {
            val proc = process
            process = null
            activePort = 0
            if (proc != null) {
                runCatching {
                    proc.destroy()
                    if (!proc.waitFor(500, TimeUnit.MILLISECONDS)) proc.destroyForcibly()
                }
            }
            runCatching { runtimeConfig.delete() }
            _status.value = _status.value.copy(running = false, port = 0)
            log("masque: stopped")
        }
    }

    fun stopQuietly() {
        val proc = process
        if (proc == null) return
        runCatching {
            synchronized(lock) {
                process = null
                activePort = 0
                proc.destroyForcibly()
                runtimeConfig.delete()
                _status.value = _status.value.copy(running = false, port = 0)
            }
        }
    }
}
