package com.roadshield.app.data

import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.net.InetAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit

class UpdateManagerTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val servers = mutableListOf<TestHttpServer>()

    private val httpClient: OkHttpClient =
        OkHttpClient
            .Builder()
            .proxy(Proxy.NO_PROXY)
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .build()

    @After
    fun tearDown() {
        servers.forEach { server -> runCatching { server.close() } }
        servers.clear()
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest
            .getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

    private fun manifest(
        versionCode: Int = 2,
        versionName: String = "1.2.2",
        apkUrl: String = "https://example.com/updates/roadshield.apk",
        sha256: String = "a".repeat(64),
        sizeBytes: Long = 1024,
        notes: String = "RoadShield update",
        publishedAt: String = "2026-12-24T12:00:00Z",
    ): UpdateManifest =
        UpdateManifest(
            versionCode = versionCode,
            versionName = versionName,
            apkUrl = apkUrl,
            sha256 = sha256,
            sizeBytes = sizeBytes,
            notes = notes,
            publishedAt = publishedAt,
        )

    private fun manifestJson(
        versionCode: String = "2",
        versionName: String = "1.2.2",
        apkUrl: String = "https://example.com/updates/roadshield.apk",
        sha256: String = "a".repeat(64),
        sizeBytes: String = "1024",
        notes: String = "RoadShield update",
        publishedAt: String = "2026-12-24T12:00:00Z",
        extraField: String = "",
    ): String =
        """
        {
          "versionCode": $versionCode,
          "versionName": "$versionName",
          "apkUrl": "$apkUrl",
          "sha256": "$sha256",
          "sizeBytes": $sizeBytes,
          "notes": "$notes",
          "publishedAt": "$publishedAt"$extraField
        }
        """.trimIndent()

    private fun startServer(
        body: ByteArray,
        status: Int = 200,
        chunked: Boolean = false,
    ): TestHttpServer = TestHttpServer(body, status, chunked).also { servers += it }

    private fun startServer(responder: (RecordedRequest, OutputStream) -> Unit): TestHttpServer =
        TestHttpServer(responder = responder).also { servers += it }

    private fun parseRangeStart(request: RecordedRequest): Int? {
        val header = request.headers["range"] ?: return null
        val match = Regex("^bytes=(\\d+)-$").matchEntire(header) ?: return null
        return match.groupValues[1].toIntOrNull()
    }

    private fun OutputStream.writeLatin1(text: String) {
        write(text.toByteArray(Charsets.ISO_8859_1))
    }

    private fun writeFullResponse(
        output: OutputStream,
        payload: ByteArray,
    ) {
        output.writeLatin1("HTTP/1.1 200 OK\r\nContent-Length: ${payload.size}\r\nConnection: close\r\n\r\n")
        output.write(payload)
        output.flush()
    }

    private fun writePartialResponse(
        output: OutputStream,
        payload: ByteArray,
        start: Int,
    ) {
        output.writeLatin1(
            "HTTP/1.1 206 Partial Content\r\n" +
                "Content-Range: bytes $start-${payload.size - 1}/${payload.size}\r\n" +
                "Content-Length: ${payload.size - start}\r\n" +
                "Connection: close\r\n\r\n",
        )
        output.write(payload, start, payload.size - start)
        output.flush()
    }

    private fun assertInvalid(json: String) {
        assertThrows(UpdateValidationException::class.java) {
            UpdateManifestCodec.parse(json.toByteArray())
        }
    }

    @Test
    fun `parse accepts valid manifest and normalizes sha256`() {
        val parsed = UpdateManifestCodec.parse(manifestJson(sha256 = "A".repeat(64)).toByteArray())
        assertEquals(2, parsed.versionCode)
        assertEquals("1.2.2", parsed.versionName)
        assertEquals("https://example.com/updates/roadshield.apk", parsed.apkUrl)
        assertEquals("a".repeat(64), parsed.sha256)
        assertEquals(1024L, parsed.sizeBytes)
        assertEquals("RoadShield update", parsed.notes)
    }

    @Test
    fun `parse rejects invalid and unexpected manifest fields`() {
        assertInvalid(manifestJson(extraField = ",\n  \"extra\": 1"))
        assertInvalid(manifestJson(versionCode = "0"))
        assertInvalid(manifestJson(versionCode = "-1"))
        assertInvalid(manifestJson(versionName = ""))
        assertInvalid(manifestJson(versionName = "   "))
        assertInvalid(manifestJson(versionName = "v".repeat(65)))
        assertInvalid(manifestJson(apkUrl = "http://example.com/updates/roadshield.apk"))
        assertInvalid(manifestJson(apkUrl = "not-a-url"))
        assertInvalid(manifestJson(apkUrl = "https://user:pass@example.com/roadshield.apk"))
        assertInvalid(manifestJson(sha256 = "a".repeat(63)))
        assertInvalid(manifestJson(sha256 = "g".repeat(64)))
        assertInvalid(manifestJson(sizeBytes = "0"))
        assertInvalid(manifestJson(sizeBytes = (150L * 1024 * 1024 + 1).toString()))
        assertInvalid(manifestJson(notes = "n".repeat(2001)))
        assertInvalid("{")
        assertThrows(UpdateValidationException::class.java) {
            UpdateManifestCodec.parse(ByteArray(UpdateManifestCodec.MAX_MANIFEST_BYTES + 1))
        }
    }

    @Test
    fun `fetchUpdateManifest parses response and rejects error status or oversized body`() {
        val server = startServer(manifestJson().toByteArray())
        val parsed = fetchUpdateManifest(httpClient, "http://127.0.0.1:${server.port}/latest.json")
        assertEquals("1.2.2", parsed.versionName)

        val errorServer = startServer("oops".toByteArray(), status = 503)
        val error =
            assertThrows(UpdateValidationException::class.java) {
                fetchUpdateManifest(httpClient, "http://127.0.0.1:${errorServer.port}/latest.json")
            }
        assertTrue(error.message.orEmpty().contains("503"))

        val bigServer =
            startServer(ByteArray(UpdateManifestCodec.MAX_MANIFEST_BYTES + 1) { ' '.code.toByte() })
        val bigError =
            assertThrows(UpdateValidationException::class.java) {
                fetchUpdateManifest(httpClient, "http://127.0.0.1:${bigServer.port}/latest.json")
            }
        assertTrue(bigError.message.orEmpty().contains("слишком большой"))
    }

    @Test
    fun `decideUpdate reports up to date for same or older version and available for newer`() {
        assertEquals(
            UpdateState.UpToDate("1.2.1"),
            decideUpdate(manifest(versionCode = 1, versionName = "1.2.1"), currentVersionCode = 1),
        )
        assertEquals(
            UpdateState.UpToDate("1.2.1"),
            decideUpdate(manifest(versionCode = 1, versionName = "1.2.1"), currentVersionCode = 2),
        )
        assertEquals(
            UpdateState.Available("1.3.0", "Notes"),
            decideUpdate(
                manifest(versionCode = 3, versionName = "1.3.0", notes = "Notes"),
                currentVersionCode = 2,
            ),
        )
    }

    @Test
    fun `runUpdateFlow does not download for up to date and downloads for newer version`() {
        var downloadCalls = 0
        val upToDateStates = mutableListOf<UpdateState>()
        val upToDateResult =
            runUpdateFlow(
                currentVersionCode = 1,
                fetchManifest = { manifest(versionCode = 1, versionName = "1.2.1") },
                download = { _, _ ->
                    downloadCalls++
                    UpdateState.Ready("1.2.1", "/unused")
                },
                onState = { upToDateStates += it },
            )
        assertEquals(UpdateState.UpToDate("1.2.1"), upToDateResult)
        assertEquals(0, downloadCalls)
        assertEquals(listOf(UpdateState.Checking, UpdateState.UpToDate("1.2.1")), upToDateStates)

        val availableStates = mutableListOf<UpdateState>()
        var downloadedManifest: UpdateManifest? = null
        val ready = UpdateState.Ready("1.3.0", "/tmp/roadshield-3.apk")
        val availableResult =
            runUpdateFlow(
                currentVersionCode = 2,
                fetchManifest = { manifest(versionCode = 3, versionName = "1.3.0") },
                download = { updateManifest, emit ->
                    downloadedManifest = updateManifest
                    emit(UpdateState.Downloading("1.3.0", 50))
                    ready
                },
                onState = { availableStates += it },
            )
        assertEquals(ready, availableResult)
        assertEquals(3, downloadedManifest?.versionCode)
        assertEquals(
            listOf(
                UpdateState.Checking,
                UpdateState.Available("1.3.0", "RoadShield update"),
                UpdateState.Downloading("1.3.0", 50),
                ready,
            ),
            availableStates,
        )
    }

    @Test
    fun `download success verifies sha256 writes final file removes part and old files`() {
        val payload = ByteArray(600_000) { ((it * 31 + 7) and 0xFF).toByte() }
        val server = startServer(payload)
        val directory = tempFolder.newFolder("updates")
        val oldFile = File(directory, "roadshield-1.apk").apply { writeText("old") }
        val stalePart = File(directory, "roadshield-2.apk.part").apply { writeText("partial") }
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = sha256(payload),
                sizeBytes = payload.size.toLong(),
            )
        val states = mutableListOf<UpdateState>()
        val result = UpdateDownloader.downloadToDirectory(httpClient, updateManifest, directory) { states += it }
        val ready = result as UpdateState.Ready
        assertEquals("1.2.2", ready.versionName)
        val expectedFile = File(directory, "roadshield-2.apk")
        assertEquals(expectedFile.absolutePath, ready.filePath)
        assertTrue(expectedFile.readBytes().contentEquals(payload))
        assertFalse(File(directory, "roadshield-2.apk.part").exists())
        assertFalse(oldFile.exists())
        assertFalse(stalePart.exists())
        assertTrue(states.isNotEmpty())
        assertTrue(states.all { it is UpdateState.Downloading })
        assertEquals(0, (states.first() as UpdateState.Downloading).percent)
        assertEquals(100, (states.last() as UpdateState.Downloading).percent)
        assertTrue(states.size >= 3)
    }

    @Test
    fun `download rejects sha mismatch and removes part file`() {
        val payload = ByteArray(32_000) { it.toByte() }
        val server = startServer(payload)
        val directory = tempFolder.newFolder("updates-mismatch")
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = "0".repeat(64),
                sizeBytes = payload.size.toLong(),
            )
        val result = UpdateDownloader.downloadToDirectory(httpClient, updateManifest, directory) { }
        assertTrue(result is UpdateState.Error)
        assertTrue((result as UpdateState.Error).message.contains("SHA-256"))
        assertFalse(File(directory, "roadshield-2.apk.part").exists())
        assertFalse(File(directory, "roadshield-2.apk").exists())
        assertTrue(directory.listFiles().isNullOrEmpty())
    }

    @Test
    fun `download rejects streaming payload larger than manifest size and removes part`() {
        val payload = ByteArray(64_000) { (it and 0xFF).toByte() }
        val server = startServer(payload, chunked = true)
        val directory = tempFolder.newFolder("updates-too-large")
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = sha256(payload),
                sizeBytes = payload.size.toLong() - 1,
            )
        val result = UpdateDownloader.downloadToDirectory(httpClient, updateManifest, directory) { }
        assertTrue(result is UpdateState.Error)
        assertTrue((result as UpdateState.Error).message.contains("превышает"))
        assertFalse(File(directory, "roadshield-2.apk.part").exists())
        assertFalse(File(directory, "roadshield-2.apk").exists())
    }

    @Test
    fun `download resumes partial file with Range and verifies whole file`() {
        val payload = ByteArray(64_000) { ((it * 17 + 3) and 0xFF).toByte() }
        val split = 20_000
        val server =
            startServer(
                responder = { request, output ->
                    val start = parseRangeStart(request)
                    if (start == null) {
                        writeFullResponse(output, payload)
                    } else {
                        writePartialResponse(output, payload, start)
                    }
                },
            )
        val directory = tempFolder.newFolder("updates-resume")
        val partFile =
            File(directory, "roadshield-2.apk.part").apply {
                writeBytes(payload.copyOfRange(0, split))
            }
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = sha256(payload),
                sizeBytes = payload.size.toLong(),
            )
        val states = mutableListOf<UpdateState>()
        val delays = mutableListOf<Long>()
        val result =
            UpdateDownloader.downloadToDirectory(
                httpClient = httpClient,
                manifest = updateManifest,
                directory = directory,
                retryDelayMs = 10,
                sleepMs = { delays += it },
                onState = { states += it },
            )
        val ready = result as UpdateState.Ready
        assertEquals("1.2.2", ready.versionName)
        val expectedFile = File(directory, "roadshield-2.apk")
        assertEquals(expectedFile.absolutePath, ready.filePath)
        assertTrue(expectedFile.readBytes().contentEquals(payload))
        assertEquals(payload.size.toLong(), expectedFile.length())
        assertFalse(partFile.exists())
        assertEquals(1, server.requests.size)
        assertEquals("bytes=$split-", server.requests.single().headers["range"])
        assertTrue(delays.isEmpty())
        assertTrue(states.isNotEmpty())
        assertEquals(100, (states.last() as UpdateState.Downloading).percent)
    }

    @Test
    fun `download overwrites part when server ignores Range and returns full 200`() {
        val payload = ByteArray(40_000) { ((it * 7 + 11) and 0xFF).toByte() }
        val server = startServer(responder = { _, output -> writeFullResponse(output, payload) })
        val directory = tempFolder.newFolder("updates-ignore-range")
        val partFile =
            File(directory, "roadshield-2.apk.part").apply {
                writeBytes(ByteArray(12_000) { 0x55 })
            }
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = sha256(payload),
                sizeBytes = payload.size.toLong(),
            )
        val delays = mutableListOf<Long>()
        val result =
            UpdateDownloader.downloadToDirectory(
                httpClient = httpClient,
                manifest = updateManifest,
                directory = directory,
                retryDelayMs = 10,
                sleepMs = { delays += it },
                onState = { },
            )
        assertTrue(result is UpdateState.Ready)
        val expectedFile = File(directory, "roadshield-2.apk")
        assertTrue(expectedFile.readBytes().contentEquals(payload))
        assertEquals(payload.size.toLong(), expectedFile.length())
        assertFalse(partFile.exists())
        assertEquals(1, server.requests.size)
        assertEquals("bytes=12000-", server.requests.single().headers["range"])
        assertTrue(delays.isEmpty())
    }

    @Test
    fun `download retries after connection drop and resumes with Range`() {
        val payload = ByteArray(50_000) { ((it * 13 + 5) and 0xFF).toByte() }
        val split = 20_000
        val server =
            startServer(
                responder = { request, output ->
                    val start = parseRangeStart(request)
                    if (start == null) {
                        output.writeLatin1(
                            "HTTP/1.1 200 OK\r\nContent-Length: ${payload.size}\r\nConnection: close\r\n\r\n",
                        )
                        output.write(payload, 0, split)
                        output.flush()
                    } else {
                        writePartialResponse(output, payload, start)
                    }
                },
            )
        val directory = tempFolder.newFolder("updates-drop")
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = sha256(payload),
                sizeBytes = payload.size.toLong(),
            )
        val delays = mutableListOf<Long>()
        val result =
            UpdateDownloader.downloadToDirectory(
                httpClient = httpClient,
                manifest = updateManifest,
                directory = directory,
                maxAttempts = 3,
                retryDelayMs = 40,
                sleepMs = { delays += it },
                onState = { },
            )
        assertTrue(result is UpdateState.Ready)
        val expectedFile = File(directory, "roadshield-2.apk")
        assertTrue(expectedFile.readBytes().contentEquals(payload))
        assertFalse(File(directory, "roadshield-2.apk.part").exists())
        assertEquals(2, server.requests.size)
        assertNull(server.requests[0].headers["range"])
        assertEquals("bytes=$split-", server.requests[1].headers["range"])
        assertEquals(listOf(40L), delays)
    }

    @Test
    fun `download rejects wrong sha for complete part without network and removes part`() {
        val partBytes = ByteArray(1024) { it.toByte() }
        val directory = tempFolder.newFolder("updates-complete-part-bad-sha")
        val partFile = File(directory, "roadshield-2.apk.part").apply { writeBytes(partBytes) }
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:9/roadshield.apk",
                sha256 = "0".repeat(64),
                sizeBytes = partBytes.size.toLong(),
            )
        val delays = mutableListOf<Long>()
        val result =
            UpdateDownloader.downloadToDirectory(
                httpClient = httpClient,
                manifest = updateManifest,
                directory = directory,
                maxAttempts = 3,
                retryDelayMs = 10,
                sleepMs = { delays += it },
                onState = { },
            )
        assertTrue(result is UpdateState.Error)
        assertTrue((result as UpdateState.Error).message.contains("SHA-256"))
        assertFalse(partFile.exists())
        assertFalse(File(directory, "roadshield-2.apk").exists())
        assertTrue(delays.isEmpty())
    }

    @Test
    fun `download exhausts retries on server errors and removes part`() {
        val server =
            startServer(
                responder = { _, output ->
                    output.writeLatin1(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    output.flush()
                },
            )
        val directory = tempFolder.newFolder("updates-retry-exhausted")
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = "a".repeat(64),
                sizeBytes = 1024,
            )
        val delays = mutableListOf<Long>()
        val result =
            UpdateDownloader.downloadToDirectory(
                httpClient = httpClient,
                manifest = updateManifest,
                directory = directory,
                maxAttempts = 3,
                retryDelayMs = 15,
                sleepMs = { delays += it },
                onState = { },
            )
        assertTrue(result is UpdateState.Error)
        assertTrue((result as UpdateState.Error).message.contains("503"))
        assertEquals(3, server.requests.size)
        assertEquals(listOf(15L, 30L), delays)
        assertFalse(File(directory, "roadshield-2.apk.part").exists())
        assertFalse(File(directory, "roadshield-2.apk").exists())
    }

    @Test
    fun `fetchUpdateManifestWithFallback switches to secondary mirror on HTTP 500`() {
        val failing = startServer(status = 500, body = "error code: 1101".toByteArray())
        val goodBody =
            """{"versionCode":10,"versionName":"1.3.0","apkUrl":"https://example.com/rs.apk","sha256":"${"a".repeat(64)}","sizeBytes":1024}"""
                .toByteArray()
        val backup = startServer(status = 200, body = goodBody)
        val parsed =
            fetchUpdateManifestWithFallback(
                httpClient = httpClient,
                manifestUrls =
                    listOf(
                        "http://127.0.0.1:${failing.port}/updates/latest.json",
                        "http://127.0.0.1:${backup.port}/updates/latest.json",
                    ),
            )
        assertEquals(10, parsed.versionCode)
        assertEquals("1.3.0", parsed.versionName)
        assertEquals(1, failing.requests.size)
        assertEquals(1, backup.requests.size)
    }

    @Test
    fun `download rejects invalid Content-Range without retrying and removes part`() {
        val payload = ByteArray(20_000) { it.toByte() }
        val split = 5_000
        val badStart = split + 1
        val server =
            startServer(
                responder = { _, output ->
                    output.writeLatin1(
                        "HTTP/1.1 206 Partial Content\r\n" +
                            "Content-Range: bytes $badStart-${payload.size - 1}/${payload.size}\r\n" +
                            "Content-Length: ${payload.size - badStart}\r\n" +
                            "Connection: close\r\n\r\n",
                    )
                    output.write(payload, badStart, payload.size - badStart)
                    output.flush()
                },
            )
        val directory = tempFolder.newFolder("updates-bad-range")
        val partFile =
            File(directory, "roadshield-2.apk.part").apply {
                writeBytes(payload.copyOfRange(0, split))
            }
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = sha256(payload),
                sizeBytes = payload.size.toLong(),
            )
        val delays = mutableListOf<Long>()
        val result =
            UpdateDownloader.downloadToDirectory(
                httpClient = httpClient,
                manifest = updateManifest,
                directory = directory,
                maxAttempts = 3,
                retryDelayMs = 10,
                sleepMs = { delays += it },
                onState = { },
            )
        assertTrue(result is UpdateState.Error)
        assertTrue((result as UpdateState.Error).message.contains("некорректный"))
        assertEquals(1, server.requests.size)
        assertEquals("bytes=$split-", server.requests.single().headers["range"])
        assertTrue(delays.isEmpty())
        assertFalse(partFile.exists())
        assertFalse(File(directory, "roadshield-2.apk").exists())
    }

    @Test
    fun `download restarts from scratch when server rejects partial Range with 416`() {
        val payload = ByteArray(30_000) { ((it * 5 + 1) and 0xFF).toByte() }
        val server =
            startServer(
                responder = { request, output ->
                    if (request.headers["range"] != null) {
                        output.writeLatin1(
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        output.flush()
                    } else {
                        writeFullResponse(output, payload)
                    }
                },
            )
        val directory = tempFolder.newFolder("updates-416")
        val partFile =
            File(directory, "roadshield-2.apk.part").apply {
                writeBytes(ByteArray(10_000) { 0x2A })
            }
        val updateManifest =
            manifest(
                versionCode = 2,
                apkUrl = "http://127.0.0.1:${server.port}/roadshield.apk",
                sha256 = sha256(payload),
                sizeBytes = payload.size.toLong(),
            )
        val delays = mutableListOf<Long>()
        val result =
            UpdateDownloader.downloadToDirectory(
                httpClient = httpClient,
                manifest = updateManifest,
                directory = directory,
                maxAttempts = 3,
                retryDelayMs = 10,
                sleepMs = { delays += it },
                onState = { },
            )
        assertTrue(result is UpdateState.Ready)
        assertTrue(File(directory, "roadshield-2.apk").readBytes().contentEquals(payload))
        assertFalse(partFile.exists())
        assertEquals(2, server.requests.size)
        assertEquals("bytes=10000-", server.requests[0].headers["range"])
        assertNull(server.requests[1].headers["range"])
        assertEquals(listOf(10L), delays)
    }

    @Test
    fun `manifest codec accepts sizeBytes and publishedAt and rejects legacy size or updatedAt`() {
        val validSha = "b".repeat(64)
        val validJson =
            """{"versionCode":14,"versionName":"1.4.2","apkUrl":"https://example.com/rs.apk","sha256":"$validSha","sizeBytes":1024,"notes":"ok","publishedAt":"2026-12-26T00:00:00Z"}"""
        val parsed = UpdateManifestCodec.parse(validJson.toByteArray())
        assertEquals(14, parsed.versionCode)
        assertEquals(1024L, parsed.sizeBytes)
        assertEquals("2026-12-26T00:00:00Z", parsed.publishedAt)

        val invalidJson =
            """{"versionCode":14,"versionName":"1.4.2","apkUrl":"https://example.com/rs.apk","sha256":"$validSha","size":1024,"notes":"bad","updatedAt":"2026-12-26T00:00:00Z"}"""
        val thrown =
            runCatching { UpdateManifestCodec.parse(invalidJson.toByteArray()) }.exceptionOrNull()
        assertTrue(thrown is UpdateValidationException)
    }

    private data class RecordedRequest(
        val requestLine: String,
        val headers: Map<String, String>,
    )

    private class TestHttpServer(
        private val body: ByteArray = ByteArray(0),
        private val status: Int = 200,
        private val chunked: Boolean = false,
        private val responder: ((RecordedRequest, OutputStream) -> Unit)? = null,
    ) : AutoCloseable {
        private val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port: Int = serverSocket.localPort
        private val recordedRequests = CopyOnWriteArrayList<RecordedRequest>()
        val requests: List<RecordedRequest>
            get() = recordedRequests.toList()

        private val thread =
            Thread {
                while (!serverSocket.isClosed) {
                    val socket =
                        try {
                            serverSocket.accept()
                        } catch (_: IOException) {
                            break
                        }
                    socket.use {
                        try {
                            handleConnection(socket)
                        } catch (_: IOException) {
                            // Client closed the connection early.
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

        private fun handleConnection(socket: Socket) {
            val reader = socket.getInputStream().bufferedReader(Charsets.ISO_8859_1)
            val requestLine = reader.readLine() ?: return
            val headers = mutableMapOf<String, String>()
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
                val colon = line.indexOf(':')
                if (colon > 0) {
                    headers[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
                }
            }
            val request = RecordedRequest(requestLine, headers)
            recordedRequests.add(request)
            val output = socket.getOutputStream()
            if (responder != null) {
                responder.invoke(request, output)
            } else if (status == 200 && chunked) {
                output.write(
                    ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                        .toByteArray(Charsets.ISO_8859_1),
                )
                var offset = 0
                while (offset < body.size) {
                    val chunkSize = minOf(8192, body.size - offset)
                    output.write((chunkSize.toString(16) + "\r\n").toByteArray(Charsets.ISO_8859_1))
                    output.write(body, offset, chunkSize)
                    output.write("\r\n".toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                    offset += chunkSize
                }
                output.write("0\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
            } else {
                val reason = if (status == 200) "OK" else "Error"
                output.write(
                    ("HTTP/1.1 $status $reason\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n")
                        .toByteArray(Charsets.ISO_8859_1),
                )
                output.write(body)
            }
            output.flush()
        }

        override fun close() {
            runCatching { serverSocket.close() }
        }
    }
}
