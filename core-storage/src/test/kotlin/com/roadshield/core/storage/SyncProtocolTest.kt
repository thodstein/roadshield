package com.roadshield.core.storage

import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

class SyncProtocolTest {
    @Test
    fun `pin transcript proof and payload password match desktop crypto vectors`() {
        val key = ByteArray(32) { it.toByte() }
        val transcript = "test-transcript".toByteArray(Charsets.UTF_8)
        assertEquals(
            "c1c93d00bdaf306db842a6e0947d51b4d41d87be788eb32969984df21ef0df76",
            SyncProtocol.proof(key, "server-proof", transcript).joinToString("") { "%02x".format(it) },
        )
        assertEquals(
            "-YsIqhTaokDUcxxILxH3Grh6ZG3deASfbKiw_6l4J8A",
            SyncProtocol.payloadPassword(key, transcript, ByteArray(32) { (0xA0 + it).toByte() }),
        )
        assertEquals(
            "d6dbf32855f36a8246341872324b2697bff0615aa2713562a7be9708d95d4906",
            SyncProtocol
                .derivePinKey("123456", transcript, SyncProtocol.PIN_ITERATIONS)
                .joinToString("") { "%02x".format(it) },
        )
    }

    @Test
    fun `decrypts cross-platform rshield wire vector`() {
        val vector =
            java.util.Base64.getDecoder().decode(
                "UlNISUVMRDEBAAAnEAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhsPDO/tTSL8rM+cOAICK4pNDgpZ1bK4qESbusnd+P4lOOFTIeli7aRYJi87iZ7uf3Etq3joznktufCWM6IGOZpMJnzKtcJI",
            )
        val plaintext = String(RshieldCrypto.decrypt(vector, "test-sync-password".toCharArray()), Charsets.UTF_8)
        assertEquals("""{"key":"warp","value":"android-warp","updated_at":123}""", plaintext)
    }

    @Test
    fun `rshield sync records use desktop snake_case field and decode legacy`() {
        val records =
            listOf(
                SyncRecord("warp", JsonPrimitive("server-warp"), 150),
                SyncRecord("domains", JsonPrimitive("client-domains"), 200),
            )
        val encoded = RshieldMerge.encode(records)
        assertTrue(encoded.contains("\"updated_at\""))
        val decoded = RshieldMerge.decode(encoded).associateBy { it.key }
        assertEquals(150L, decoded.getValue("warp").updatedAt)
        val legacy = RshieldMerge.decode("""[{"key":"domains","value":"legacy","updatedAt":123}]""")
        assertEquals(123L, legacy.single().updatedAt)
    }

    @Test
    fun `tls13 mutual sync merges records both ways`() {
        val clientDevice = SyncDeviceState.ephemeral()
        val serverDevice = SyncDeviceState.ephemeral()
        val listener = SelfSignedTls.newServerSocket(0, null, serverDevice)
        val port = listener.localPort
        val serverLocal =
            listOf(
                SyncRecord("warp", JsonPrimitive("server-warp"), 150),
                SyncRecord("domains", JsonPrimitive("server-domains"), 100),
            )
        var serverResult: SyncSessionOutcome? = null
        var serverError: Throwable? = null
        val serverThread =
            thread(name = "sync-test-server") {
                try {
                    listener.soTimeout = 10_000
                    val socket = listener.accept() as SSLSocket
                    socket.use {
                        it.soTimeout = 10_000
                        serverResult = SyncProtocol.runServerSession(it, serverLocal, "123456", serverDevice)
                    }
                } catch (error: Throwable) {
                    serverError = error
                } finally {
                    runCatching { listener.close() }
                }
            }
        val clientLocal =
            listOf(
                SyncRecord("warp", JsonPrimitive("client-old"), 100),
                SyncRecord("domains", JsonPrimitive("client-domains"), 200),
                SyncRecord("worker", JsonPrimitive("client-worker"), 120),
                SyncRecord("future", JsonPrimitive("evil"), Long.MAX_VALUE / 2),
            )
        val clientSocket = SelfSignedTls.connect("127.0.0.1", port, 10_000, clientDevice)
        val clientResult =
            clientSocket.use {
                it.soTimeout = 10_000
                val result = SyncProtocol.runClientSession(it, clientLocal, "123456", clientDevice)
                assertEquals("TLSv1.3", it.session.protocol)
                result
            }
        serverThread.join(10_000)
        serverError?.let { throw AssertionError("server failed: ${it.message}", it) }
        val serverMerged = requireNotNull(serverResult)
        val clientByKey = clientResult.records.associateBy { it.key }
        val serverByKey = serverMerged.records.associateBy { it.key }
        assertEquals(3, clientResult.records.size)
        assertEquals(3, serverMerged.records.size)
        assertEquals(JsonPrimitive("server-warp"), clientByKey.getValue("warp").value)
        assertEquals(JsonPrimitive("client-domains"), clientByKey.getValue("domains").value)
        assertEquals(JsonPrimitive("client-worker"), clientByKey.getValue("worker").value)
        assertEquals(JsonPrimitive("client-domains"), serverByKey.getValue("domains").value)
        assertEquals(32, clientResult.peerPublicKey.size)
        assertEquals(32, clientResult.peerTlsCertSha256.size)
        assertEquals(32, serverMerged.peerPublicKey.size)
        assertEquals(32, serverMerged.peerTlsCertSha256.size)
    }

    @Test
    fun `client prefers server value on timestamp tie so both sides converge`() {
        val clientDevice = SyncDeviceState.ephemeral()
        val serverDevice = SyncDeviceState.ephemeral()
        val listener = SelfSignedTls.newServerSocket(0, null, serverDevice)
        val port = listener.localPort
        var serverResult: SyncSessionOutcome? = null
        val serverThread =
            thread {
                listener.soTimeout = 10_000
                val socket = listener.accept() as SSLSocket
                socket.use {
                    it.soTimeout = 10_000
                    serverResult =
                        SyncProtocol.runServerSession(
                            it,
                            listOf(SyncRecord("domains", JsonPrimitive("server-tie"), 100)),
                            "123456",
                            serverDevice,
                        )
                }
                runCatching { listener.close() }
            }
        val socket = SelfSignedTls.connect("127.0.0.1", port, 10_000, clientDevice)
        val clientResult =
            socket.use {
                it.soTimeout = 10_000
                SyncProtocol.runClientSession(
                    it,
                    listOf(SyncRecord("domains", JsonPrimitive("client-tie"), 100)),
                    "123456",
                    clientDevice,
                )
            }
        serverThread.join(10_000)
        assertEquals(JsonPrimitive("server-tie"), clientResult.records.single().value)
        assertEquals(JsonPrimitive("server-tie"), requireNotNull(serverResult).records.single().value)
    }

    @Test
    fun `wrong pin is rejected before records are exchanged`() {
        val clientDevice = SyncDeviceState.ephemeral()
        val serverDevice = SyncDeviceState.ephemeral()
        val listener = SelfSignedTls.newServerSocket(0, null, serverDevice)
        val port = listener.localPort
        var serverError: Throwable? = null
        var serverResult: SyncSessionOutcome? = null
        val serverThread =
            thread(name = "sync-test-wrong-pin") {
                try {
                    listener.soTimeout = 10_000
                    val socket = listener.accept() as SSLSocket
                    socket.use {
                        it.soTimeout = 2_000
                        serverResult =
                            SyncProtocol.runServerSession(
                                it,
                                listOf(SyncRecord("warp", JsonPrimitive("server-secret"), 1)),
                                "123456",
                                serverDevice,
                            )
                    }
                } catch (error: Throwable) {
                    serverError = error
                } finally {
                    runCatching { listener.close() }
                }
            }
        val socket = SelfSignedTls.connect("127.0.0.1", port, 10_000, clientDevice)
        var clientError: Throwable? = null
        var clientResult: SyncSessionOutcome? = null
        socket.use {
            it.soTimeout = 3_000
            try {
                clientResult =
                    SyncProtocol.runClientSession(
                        it,
                        listOf(SyncRecord("domains", JsonPrimitive("client-only"), 2)),
                        "654321",
                        clientDevice,
                    )
            } catch (error: Throwable) {
                clientError = error
            }
        }
        serverThread.join(10_000)
        assertNotNull(clientError)
        assertNotNull(serverError)
        assertEquals(null, clientResult)
        assertEquals(null, serverResult)
    }

    @Test
    fun `sanitize drops empty keys and future timestamps`() {
        val now = System.currentTimeMillis() / 1000
        val sanitized =
            SyncProtocol.sanitizeRecords(
                listOf(
                    SyncRecord("ok", JsonPrimitive("v"), now),
                    SyncRecord("", JsonPrimitive("v"), now),
                    SyncRecord("future", JsonPrimitive("v"), now + 200_000),
                ),
            )
        assertEquals(listOf("ok"), sanitized.map { it.key })
    }
}
