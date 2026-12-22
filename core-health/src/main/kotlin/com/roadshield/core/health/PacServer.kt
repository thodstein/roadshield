package com.roadshield.core.health

import com.roadshield.core.network.model.PAC_SERVER_PORT
import java.io.BufferedReader
import java.io.Closeable
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.nio.charset.StandardCharsets
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/**
 * Lightweight local HTTP server serving the dynamic /proxy.pac script (ТЗ §6):
 *   http://<PHONE_IP>:10809/proxy.pac
 * Only GET/HEAD /proxy.pac is allowed; other paths -> 404, other methods -> 405.
 * Stops together with the VPN / hotspot toggle.
 */
class PacServer(
    private val port: Int = PAC_SERVER_PORT,
    private val bindHost: String = "0.0.0.0",
    private val maxRequests: Int = 4,
    private val pacProvider: () -> String,
) : Closeable {
    private var serverSocket: ServerSocket? = null
    private var executor: ExecutorService? = null
    private var acceptThread: Thread? = null
    private val pendingSlots = Semaphore(maxRequests * 4, true)

    @Volatile
    private var running: Boolean = false

    val boundPort: Int
        get() = serverSocket?.localPort ?: port

    val isRunning: Boolean
        get() = running

    @Synchronized
    fun start() {
        if (running) return
        val socket = ServerSocket(port, 16, InetAddress.getByName(bindHost))
        socket.reuseAddress = true
        serverSocket = socket
        val pool =
            Executors.newFixedThreadPool(maxRequests) { runnable ->
                Thread(runnable, "roadshield-pac-http").apply { isDaemon = true }
            }
        executor = pool
        running = true
        acceptThread =
            Thread({ acceptLoop(socket, pool) }, "roadshield-pac-accept").apply {
                isDaemon = true
                start()
            }
    }

    private fun acceptLoop(
        socket: ServerSocket,
        pool: ExecutorService,
    ) {
        while (running && !socket.isClosed) {
            val client =
                try {
                    socket.accept()
                } catch (_: SocketException) {
                    break
                } catch (_: Exception) {
                    continue
                }
            if (!pendingSlots.tryAcquire()) {
                runCatching { client.close() }
                continue
            }
            runCatching {
                pool.submit {
                    try {
                        handleClient(client)
                    } finally {
                        pendingSlots.release()
                    }
                }
            }.onFailure {
                pendingSlots.release()
                runCatching { client.close() }
            }
        }
    }

    private fun handleClient(client: Socket) {
        try {
            client.soTimeout = 3000
            val reader = BufferedReader(InputStreamReader(client.getInputStream(), StandardCharsets.US_ASCII))
            val requestLine = reader.readLine() ?: return
            // Drain headers (bounded) so clients do not get connection resets mid-write.
            var headerLines = 0
            while (headerLines < 64) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
                headerLines++
            }
            val parts = requestLine.split(" ")
            if (parts.size < 2) {
                writeResponse(client, 400, "Bad Request", "text/plain; charset=utf-8", "Bad Request".toByteArray(), false)
                return
            }
            val method = parts[0].uppercase()
            val rawTarget = parts[1]
            if (method != "GET" && method != "HEAD") {
                writeResponse(
                    client,
                    405,
                    "Method Not Allowed",
                    "text/plain; charset=utf-8",
                    "Method Not Allowed".toByteArray(),
                    false,
                    extraHeaders = "Allow: GET, HEAD\r\n",
                )
                return
            }
            val path = rawTarget.substringBefore('?')
            if (path != PAC_PATH) {
                writeResponse(client, 404, "Not Found", "text/plain; charset=utf-8", "Not Found".toByteArray(), method == "HEAD")
                return
            }
            val pacBytes =
                runCatching { pacProvider() }
                    .getOrElse {
                        writeResponse(
                            client,
                            500,
                            "Internal Server Error",
                            "text/plain; charset=utf-8",
                            "Internal Server Error".toByteArray(),
                            method == "HEAD",
                        )
                        return
                    }.toByteArray(StandardCharsets.UTF_8)
            writeResponse(
                client,
                200,
                "OK",
                PAC_CONTENT_TYPE,
                pacBytes,
                method == "HEAD",
                extraHeaders = "Cache-Control: no-store\r\n",
            )
        } catch (_: Exception) {
            // Client disconnected or timed out: nothing to persist.
        } finally {
            runCatching { client.close() }
        }
    }

    private fun writeResponse(
        client: Socket,
        code: Int,
        reason: String,
        contentType: String,
        body: ByteArray,
        headOnly: Boolean,
        extraHeaders: String = "",
    ) {
        val header =
            buildString {
                append("HTTP/1.1 $code $reason\r\n")
                append("Content-Type: $contentType\r\n")
                append("Content-Length: ${body.size}\r\n")
                append(extraHeaders)
                append("Connection: close\r\n")
                append("\r\n")
            }.toByteArray(StandardCharsets.US_ASCII)
        val output = client.getOutputStream()
        output.write(header)
        if (!headOnly) output.write(body)
        output.flush()
    }

    @Synchronized
    fun stop() {
        running = false
        runCatching { serverSocket?.close() }
        serverSocket = null
        executor?.shutdownNow()
        runCatching { executor?.awaitTermination(500, TimeUnit.MILLISECONDS) }
        executor = null
    }

    override fun close() {
        stop()
    }

    companion object {
        const val PAC_PATH: String = "/proxy.pac"
        const val PAC_CONTENT_TYPE: String = "application/x-ns-proxy-autoconfig"
    }
}
