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

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError

    private val _uploadBytes = MutableStateFlow(0L)
    val uploadBytes: StateFlow<Long> = _uploadBytes

    private val _downloadBytes = MutableStateFlow(0L)
    val downloadBytes: StateFlow<Long> = _downloadBytes

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs

    fun setState(newState: ConnectionState) {
        _state.value = newState
        if (newState == ConnectionState.CONNECTED) {
            _lastError.value = null
        }
    }

    fun setActiveChannel(channel: String) {
        _activeChannel.value = channel
    }

    fun setError(message: String?) {
        _lastError.value = message
        if (message != null) {
            _state.value = ConnectionState.DISCONNECTED
        }
    }

    fun updateTraffic(
        upload: Long,
        download: Long,
    ) {
        _uploadBytes.value = upload
        _downloadBytes.value = download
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
