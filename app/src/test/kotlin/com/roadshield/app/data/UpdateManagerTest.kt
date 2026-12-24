package com.roadshield.app.data

import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.ServerSocket
import java.security.MessageDigest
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

    private class TestHttpServer(
        private val body: ByteArray,
        private val status: Int,
        private val chunked: Boolean,
    ) : AutoCloseable {
        private val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port: Int = serverSocket.localPort
        private val thread =
            Thread {
                try {
                    while (!serverSocket.isClosed) {
                        serverSocket.accept().use { socket ->
                            val reader = socket.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                            while (true) {
                                val line = reader.readLine() ?: break
                                if (line.isEmpty()) break
                            }
                            val output = socket.getOutputStream()
                            if (status == 200 && chunked) {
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
                    }
                } catch (_: IOException) {
                    // Socket closed by close().
                }
            }.apply {
                isDaemon = true
                start()
            }

        override fun close() {
            runCatching { serverSocket.close() }
        }
    }
}
