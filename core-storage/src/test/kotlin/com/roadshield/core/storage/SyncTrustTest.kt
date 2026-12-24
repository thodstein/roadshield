package com.roadshield.core.storage

import kotlinx.serialization.json.JsonPrimitive
import net.i2p.crypto.eddsa.EdDSAPrivateKey
import net.i2p.crypto.eddsa.EdDSAPublicKey
import net.i2p.crypto.eddsa.spec.EdDSANamedCurveTable
import net.i2p.crypto.eddsa.spec.EdDSAPrivateKeySpec
import net.i2p.crypto.eddsa.spec.EdDSAPublicKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class SyncTrustTest {
    private data class SyncExchange(
        val client: Result<SyncSessionOutcome>,
        val server: Result<SyncSessionOutcome>,
    )

    @Test
    fun `pinned peer trust allows exchange and outcome exposes peer identity without pin`() {
        val clientDevice = SyncDeviceState.ephemeral()
        val serverDevice = SyncDeviceState.ephemeral()
        val exchange =
            runExchange(
                clientDevice.copy(trustedPeer = trustedPeer(serverDevice)),
                serverDevice.copy(trustedPeer = trustedPeer(clientDevice)),
                clientRecords =
                    listOf(
                        SyncRecord("domains", JsonPrimitive("client-domains"), 200),
                        SyncRecord("worker", JsonPrimitive("client-worker"), 120),
                    ),
                serverRecords =
                    listOf(
                        SyncRecord("domains", JsonPrimitive("server-old"), 100),
                        SyncRecord("warp", JsonPrimitive("server-warp"), 150),
                    ),
            )
        val clientOutcome = exchange.client.getOrThrow()
        val serverOutcome = exchange.server.getOrThrow()
        assertArrayEquals(ed25519PublicKey(serverDevice), clientOutcome.peerPublicKey)
        assertArrayEquals(certSha256(serverDevice), clientOutcome.peerTlsCertSha256)
        assertArrayEquals(ed25519PublicKey(clientDevice), serverOutcome.peerPublicKey)
        assertArrayEquals(certSha256(clientDevice), serverOutcome.peerTlsCertSha256)
        val clientByKey = clientOutcome.records.associateBy { it.key }
        val serverByKey = serverOutcome.records.associateBy { it.key }
        assertEquals(3, clientOutcome.records.size)
        assertEquals(3, serverOutcome.records.size)
        assertEquals(JsonPrimitive("client-domains"), clientByKey.getValue("domains").value)
        assertEquals(JsonPrimitive("server-warp"), clientByKey.getValue("warp").value)
        assertEquals(JsonPrimitive("client-domains"), serverByKey.getValue("domains").value)
        assertEquals(JsonPrimitive("client-worker"), serverByKey.getValue("worker").value)

        val fieldNames =
            SyncSessionOutcome::class.java.declaredFields
                .map { it.name }
                .toSet()
        assertEquals(setOf("records", "peerPublicKey", "peerTlsCertSha256"), fieldNames)
        assertTrue(SyncSessionOutcome::class.java.declaredMethods.none { it.name == "getPin" })
        assertFalse(clientOutcome.toString().contains("123456"))
        assertFalse(serverOutcome.toString().contains("123456"))
    }

    @Test
    fun `client rejects pinned server certificate mismatch before records`() {
        val clientDevice = SyncDeviceState.ephemeral()
        val serverDevice = SyncDeviceState.ephemeral()
        val wrongPin = trustedPeer(serverDevice, certSha = mutate(certSha256(serverDevice)))
        val exchange = runExchange(clientDevice.copy(trustedPeer = wrongPin), serverDevice)
        assertTrue(exchange.client.isFailure)
        assertTrue(exchange.server.isFailure)
        val error = exchange.client.exceptionOrNull()
        assertNotNull(error)
        assertTrue(
            exceptionChain(requireNotNull(error)).any {
                it is CertificateException || it.message?.contains("pinned peer certificate mismatch") == true
            },
        )
    }

    @Test
    fun `server rejects pinned client certificate mismatch before records`() {
        val clientDevice = SyncDeviceState.ephemeral()
        val serverDevice = SyncDeviceState.ephemeral()
        val wrongPin = trustedPeer(clientDevice, certSha = mutate(certSha256(clientDevice)))
        val exchange = runExchange(clientDevice, serverDevice.copy(trustedPeer = wrongPin))
        assertTrue(exchange.client.isFailure)
        assertTrue(exchange.server.isFailure)
        val error = requireNotNull(exchange.server.exceptionOrNull())
        assertTrue(
            exceptionChain(error).any {
                it is CertificateException || it.message?.contains("pinned peer certificate mismatch") == true
            },
        )
    }

    @Test
    fun `client rejects untrusted ed25519 peer before sending proof or payload`() {
        val clientDevice = SyncDeviceState.ephemeral()
        val serverDevice = SyncDeviceState.ephemeral()
        val wrongPin = trustedPeer(serverDevice, publicKey = mutate(ed25519PublicKey(serverDevice)))
        val exchange =
            runExchange(
                clientDevice.copy(trustedPeer = wrongPin),
                serverDevice,
                serverRecords = listOf(SyncRecord("warp", JsonPrimitive("server-secret"), 1)),
            )
        val error = exchange.client.exceptionOrNull()
        assertNotNull(error)
        assertTrue(error is SyncProtocolException)
        assertEquals("pairing peer is not trusted", error?.message)
        assertTrue(exchange.server.isFailure)
    }

    @Test
    fun `server rejects untrusted ed25519 peer before sending hello or proof`() {
        val clientDevice = SyncDeviceState.ephemeral()
        val serverDevice = SyncDeviceState.ephemeral()
        val wrongPin = trustedPeer(clientDevice, publicKey = mutate(ed25519PublicKey(clientDevice)))
        val exchange =
            runExchange(
                clientDevice,
                serverDevice.copy(trustedPeer = wrongPin),
                clientRecords = listOf(SyncRecord("domains", JsonPrimitive("client-secret"), 1)),
            )
        val error = exchange.server.exceptionOrNull()
        assertNotNull(error)
        assertTrue(error is SyncProtocolException)
        assertEquals("pairing peer is not trusted", error?.message)
        assertTrue(exchange.client.isFailure)
    }

    @Test
    fun `identity store persists peer trust and pinned exchange succeeds across sessions`() {
        val clientSecrets = InMemorySecretStore()
        val serverSecrets = InMemorySecretStore()
        var now = 1_700_000_100L
        val clientStore = SyncIdentityStore(clientSecrets) { now }
        val serverStore = SyncIdentityStore(serverSecrets) { now }
        val clientIdentity = clientStore.ensureIdentity()
        val serverIdentity = serverStore.ensureIdentity()

        val first =
            runExchange(
                clientIdentity,
                serverIdentity,
                clientRecords = listOf(SyncRecord("domains", JsonPrimitive("client-domains"), 200)),
                serverRecords =
                    listOf(
                        SyncRecord("domains", JsonPrimitive("server-old"), 100),
                        SyncRecord("worker", JsonPrimitive("server-worker"), 150),
                    ),
            )
        val firstClient = first.client.getOrThrow()
        val firstServer = first.server.getOrThrow()
        assertEquals(2, firstClient.records.size)
        assertEquals(2, firstServer.records.size)
        assertArrayEquals(ed25519PublicKey(serverIdentity), firstClient.peerPublicKey)
        assertArrayEquals(certSha256(serverIdentity), firstClient.peerTlsCertSha256)
        assertArrayEquals(ed25519PublicKey(clientIdentity), firstServer.peerPublicKey)
        assertArrayEquals(certSha256(clientIdentity), firstServer.peerTlsCertSha256)

        val clientRemembered = clientStore.rememberPeer(firstClient.peerPublicKey, firstClient.peerTlsCertSha256)
        val serverRemembered = serverStore.rememberPeer(firstServer.peerPublicKey, firstServer.peerTlsCertSha256)
        val clientPeer = requireNotNull(clientRemembered.trustedPeer)
        val serverPeer = requireNotNull(serverRemembered.trustedPeer)
        assertEquals(now, clientPeer.pairedAtEpochSec)
        assertEquals(now, serverPeer.pairedAtEpochSec)
        assertArrayEquals(ed25519PublicKey(serverIdentity), decodeB64(clientPeer.ed25519PublicKeyB64))
        assertArrayEquals(certSha256(serverIdentity), decodeB64(clientPeer.tlsCertSha256B64))
        assertArrayEquals(ed25519PublicKey(clientIdentity), decodeB64(serverPeer.ed25519PublicKeyB64))
        assertArrayEquals(certSha256(clientIdentity), decodeB64(serverPeer.tlsCertSha256B64))
        assertEquals(clientRemembered, clientStore.load())
        assertEquals(serverRemembered, serverStore.load())
        assertEquals(clientIdentity.ed25519SeedB64, clientRemembered.ed25519SeedB64)
        assertEquals(serverIdentity.ed25519SeedB64, serverRemembered.ed25519SeedB64)

        now = 1_700_000_500L
        val second =
            runExchange(
                requireNotNull(clientStore.load()),
                requireNotNull(serverStore.load()),
                clientRecords = listOf(SyncRecord("domains", JsonPrimitive("client-latest"), 300)),
                serverRecords = listOf(SyncRecord("domains", JsonPrimitive("server-latest"), 250)),
            )
        val secondClient = second.client.getOrThrow()
        val secondServer = second.server.getOrThrow()
        assertEquals(JsonPrimitive("client-latest"), secondClient.records.single().value)
        assertEquals(JsonPrimitive("client-latest"), secondServer.records.single().value)
        assertArrayEquals(decodeB64(clientPeer.ed25519PublicKeyB64), secondClient.peerPublicKey)
        assertArrayEquals(decodeB64(clientPeer.tlsCertSha256B64), secondClient.peerTlsCertSha256)
        assertArrayEquals(decodeB64(serverPeer.ed25519PublicKeyB64), secondServer.peerPublicKey)
        assertArrayEquals(decodeB64(serverPeer.tlsCertSha256B64), secondServer.peerTlsCertSha256)
        assertEquals(clientRemembered, clientStore.load())
        assertEquals(serverRemembered, serverStore.load())
    }

    @Test
    fun `failed pin exchange leaves stored identity trust unchanged`() {
        val secrets = InMemorySecretStore()
        val store = SyncIdentityStore(secrets)
        val device = store.ensureIdentity()
        val exchange =
            runExchange(
                device,
                SyncDeviceState.ephemeral(),
                clientPin = "654321",
                serverPin = "123456",
            )
        assertTrue(exchange.client.isFailure)
        assertTrue(exchange.server.isFailure)
        assertNull(store.load()?.trustedPeer)
        assertEquals(device, store.load())
    }

    private fun runExchange(
        clientDevice: SyncDeviceState,
        serverDevice: SyncDeviceState,
        clientPin: String = "123456",
        serverPin: String = "123456",
        clientRecords: List<SyncRecord> = listOf(SyncRecord("domains", JsonPrimitive("client-domains"), 200)),
        serverRecords: List<SyncRecord> = listOf(SyncRecord("warp", JsonPrimitive("server-warp"), 150)),
        timeoutMs: Int = 10_000,
    ): SyncExchange {
        val port = ServerSocket(0).use { it.localPort }
        val bound = CountDownLatch(1)
        var serverResult: Result<SyncSessionOutcome>? = null
        val serverThread =
            thread(name = "sync-trust-server") {
                serverResult =
                    runCatching {
                        SyncProtocol.server(
                            port = port,
                            localRecords = serverRecords,
                            pin = serverPin,
                            device = serverDevice,
                            bindAddress = InetAddress.getByName("127.0.0.1"),
                            timeoutMs = timeoutMs,
                            onBound = { bound.countDown() },
                        )
                    }
            }
        try {
            if (!bound.await(5, TimeUnit.SECONDS)) {
                val failure = serverResult?.exceptionOrNull()
                if (failure != null) throw AssertionError("sync server failed to bind: ${failure.message}", failure)
                throw AssertionError("sync server did not bind")
            }
            val clientResult =
                runCatching {
                    SyncProtocol.client(
                        host = "127.0.0.1",
                        port = port,
                        localRecords = clientRecords,
                        pin = clientPin,
                        device = clientDevice,
                        timeoutMs = timeoutMs,
                    )
                }
            serverThread.join(timeoutMs + 2_000L)
            check(!serverThread.isAlive) { "sync server thread did not finish" }
            return SyncExchange(clientResult, requireNotNull(serverResult))
        } finally {
            if (serverThread.isAlive) serverThread.interrupt()
        }
    }

    private fun trustedPeer(
        device: SyncDeviceState,
        publicKey: ByteArray = ed25519PublicKey(device),
        certSha: ByteArray = certSha256(device),
    ): TrustedSyncPeer =
        TrustedSyncPeer(
            ed25519PublicKeyB64 = encodeB64(publicKey),
            tlsCertSha256B64 = encodeB64(certSha),
            pairedAtEpochSec = 1_700_000_000L,
        )

    private fun ed25519PublicKey(device: SyncDeviceState): ByteArray {
        val seed = decodeB64(device.ed25519SeedB64)
        val curve = EdDSANamedCurveTable.ED_25519_CURVE_SPEC
        val privateKey = EdDSAPrivateKey(EdDSAPrivateKeySpec(seed, curve))
        return EdDSAPublicKey(EdDSAPublicKeySpec(privateKey.a, curve)).abyte
    }

    private fun certSha256(device: SyncDeviceState): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(decodeB64(device.tlsCertDerB64))

    private fun mutate(bytes: ByteArray): ByteArray = bytes.copyOf().also { it[0] = (it[0].toInt() xor 0x5A).toByte() }

    private fun exceptionChain(error: Throwable): List<Throwable> = generateSequence(error) { it.cause }.take(10).toList()

    private fun encodeB64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun decodeB64(value: String): ByteArray = Base64.getDecoder().decode(value)
}
