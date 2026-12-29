package com.roadshield.app.runtime

import com.roadshield.core.storage.LogMasker
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

enum class ConnectionState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    SEARCHING,
}

/**
 * Process-wide runtime state shared between the VpnService, TileService and UI.
 */
object VpnRuntime {
    private const val MAX_LOGS = 500
    private val logLines = ArrayDeque<String>()

    private val _state = MutableStateFlow(ConnectionState.DISCONNECTED)
    val state: StateFlow<ConnectionState> = _state

    private val _activeChannel = MutableStateFlow("")
    val activeChannel: StateFlow<String> = _activeChannel

    private val _activeLatencyMs = MutableStateFlow<Long?>(null)
    val activeLatencyMs: StateFlow<Long?> = _activeLatencyMs

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError

    private val _tunnelVerified = MutableStateFlow<Boolean?>(null)
    val tunnelVerified: StateFlow<Boolean?> = _tunnelVerified

    private val _tunnelExitIp = MutableStateFlow<String?>(null)
    val tunnelExitIp: StateFlow<String?> = _tunnelExitIp

    private val _activeProxyPort = MutableStateFlow<Int?>(null)
    val activeProxyPort: StateFlow<Int?> = _activeProxyPort

    private val _uploadBytes = MutableStateFlow(0L)
    val uploadBytes: StateFlow<Long> = _uploadBytes

    private val _downloadBytes = MutableStateFlow(0L)
    val downloadBytes: StateFlow<Long> = _downloadBytes

    private val _uploadSpeedBps = MutableStateFlow(0L)
    val uploadSpeedBps: StateFlow<Long> = _uploadSpeedBps

    private val _downloadSpeedBps = MutableStateFlow(0L)
    val downloadSpeedBps: StateFlow<Long> = _downloadSpeedBps

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs

    fun setChannel(channel: String) {
        _activeChannel.value = channel
    }

    fun setState(newState: ConnectionState) {
        _state.value = newState
        if (newState == ConnectionState.CONNECTED) {
            _lastError.value = null
        } else if (newState == ConnectionState.DISCONNECTED) {
            _uploadSpeedBps.value = 0L
            _downloadSpeedBps.value = 0L
            _activeLatencyMs.value = null
            _tunnelVerified.value = null
            _tunnelExitIp.value = null
            _activeProxyPort.value = null
        }
    }

    fun setActiveProxyPort(port: Int?) {
        _activeProxyPort.value = port
    }

    fun setTunnelProbeResult(
        reachable: Boolean?,
        exitIp: String? = null,
    ) {
        _tunnelVerified.value = reachable
        _tunnelExitIp.value = exitIp
    }

    fun setActiveChannel(
        channel: String,
        latencyMs: Long? = null,
    ) {
        _activeChannel.value = channel
        _activeLatencyMs.value = latencyMs
    }

    fun setError(message: String?) {
        _lastError.value = message
        if (message != null) {
            _state.value = ConnectionState.DISCONNECTED
            _uploadSpeedBps.value = 0L
            _downloadSpeedBps.value = 0L
            _activeLatencyMs.value = null
            _tunnelVerified.value = null
            _tunnelExitIp.value = null
            _activeProxyPort.value = null
        }
    }

    fun updateTraffic(
        uploadDelta: Long,
        downloadDelta: Long,
        intervalSeconds: Long = 2L,
    ) {
        val divisor = intervalSeconds.coerceAtLeast(1L)
        _uploadBytes.value += uploadDelta.coerceAtLeast(0L)
        _downloadBytes.value += downloadDelta.coerceAtLeast(0L)
        _uploadSpeedBps.value = uploadDelta.coerceAtLeast(0L) / divisor
        _downloadSpeedBps.value = downloadDelta.coerceAtLeast(0L) / divisor
    }

    fun resetTraffic() {
        _uploadBytes.value = 0L
        _downloadBytes.value = 0L
        _uploadSpeedBps.value = 0L
        _downloadSpeedBps.value = 0L
    }

    @Synchronized
    fun appendLog(line: String) {
        val masked = LogMasker.mask(line)
        logLines.addLast(masked)
        while (logLines.size > MAX_LOGS) logLines.removeFirst()
        _logs.value = logLines.toList()
    }

    @Synchronized
    fun clearLogs() {
        logLines.clear()
        _logs.value = emptyList()
    }
}
