package com.roadshield.core.storage

import com.roadshield.core.warp.X25519
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import net.i2p.crypto.eddsa.EdDSAEngine
import net.i2p.crypto.eddsa.EdDSAPrivateKey
import net.i2p.crypto.eddsa.EdDSAPublicKey
import net.i2p.crypto.eddsa.spec.EdDSANamedCurveTable
import net.i2p.crypto.eddsa.spec.EdDSAPrivateKeySpec
import net.i2p.crypto.eddsa.spec.EdDSAPublicKeySpec
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet6Address
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket

class SyncProtocolException(
    message: String,
) : Exception(message)

data class SyncSessionOutcome(
    val records: List<SyncRecord>,
    val peerPublicKey: ByteArray,
    val peerTlsCertSha256: ByteArray,
)

/**
 * Local Wi-Fi sync protocol compatible with desktop/src-tauri/src/sync.rs:
 * TLS 1.3 transport -> Ed25519 hello + random 6-digit PIN HMAC proofs (PBKDF2 600k)
 * -> `.rshield` encrypted record exchange (session key derived from PIN transcript)
 * -> two-way merge by timestamp.
 *
 * Device identity (Ed25519 seed + self-signed P-256 certificate/key) comes from
 * [SyncDeviceState]; when a trusted peer is stored, its Ed25519 public key and TLS
 * leaf certificate SHA-256 are pinned, otherwise the first exchange is TOFU and the
 * caller records peer material via [SyncIdentityStore.rememberPeer].
 */
object SyncProtocol {
    const val PORT: Int = 45873
    const val SERVICE_TYPE: String = "_roadshield-sync._tcp."
    const val PIN_ITERATIONS: Int = 600_000
    const val PAYLOAD_ITERATIONS: Int = 100_000
    const val MAX_FRAME_BYTES: Int = 4 * 1024 * 1024
    private const val MAX_HANDSHAKE_BYTES: Int = 4096
    private const val HANDSHAKE_TIMEOUT_NANOS: Long = 10_000_000_000L
    private const val MAX_FUTURE_SKEW_SECS: Long = 86_400L
    private const val HANDSHAKE_LABEL = "roadshield-sync-v1"
    private val random = SecureRandom()
    private val curve = EdDSANamedCurveTable.ED_25519_CURVE_SPEC
    private val json = Json { ignoreUnknownKeys = true }

    private class Identity(
        val privateKey: PrivateKey,
        val publicKey: ByteArray,
    )

    @Serializable
    private data class ClientHelloDto(
        val nonce: List<Int>,
        @SerialName("public_key") val publicKey: List<Int>,
        @SerialName("ecdh_public_key") val ecdhPublicKey: List<Int>,
        val signature: List<Int>,
    )

    @Serializable
    private data class ServerHelloDto(
        val nonce: List<Int>,
        @SerialName("echo_nonce") val echoNonce: List<Int>,
        @SerialName("public_key") val publicKey: List<Int>,
        @SerialName("ecdh_public_key") val ecdhPublicKey: List<Int>,
        val signature: List<Int>,
    )

    @Serializable
    private data class ProofDto(
        val proof: List<Int>,
    )

    fun generatePin(): String = String.format(java.util.Locale.US, "%06d", random.nextInt(1_000_000))

    fun validatePin(pin: String): Boolean = pin.length == 6 && pin.all { it in '0'..'9' }

    fun sanitizeRecords(records: List<SyncRecord>): List<SyncRecord> {
        val maxAllowed = System.currentTimeMillis() / 1000 + MAX_FUTURE_SKEW_SECS
        return records.filter { record ->
            record.key.isNotBlank() && record.key.length <= 128 && record.updatedAt <= maxAllowed
        }
    }

    fun client(
        host: String,
        port: Int,
        localRecords: List<SyncRecord>,
        pin: String,
        device: SyncDeviceState = SyncDeviceState.ephemeral(),
        timeoutMs: Int = 20_000,
    ): SyncSessionOutcome {
        if (!validatePin(pin)) throw SyncProtocolException("PIN must contain 6 digits")
        val pinnedServerCert = device.trustedPeer?.let { SyncDeviceStateCodec.trustedPeerCertSha256(it) }
        val socket = SelfSignedTls.connect(host, port, timeoutMs, device, pinnedServerCert)
        socket.use { sslSocket ->
            sslSocket.soTimeout = minOf(timeoutMs, 10_000)
            return runClientSession(sslSocket, localRecords, pin, device)
        }
    }

    fun server(
        port: Int,
        localRecords: List<SyncRecord>,
        pin: String,
        device: SyncDeviceState = SyncDeviceState.ephemeral(),
        bindAddress: InetAddress? = null,
        timeoutMs: Int = 60_000,
        onBound: (() -> Unit)? = null,
    ): SyncSessionOutcome {
        if (!validatePin(pin)) throw SyncProtocolException("PIN must contain 6 digits")
        val pinnedClientCert = device.trustedPeer?.let { SyncDeviceStateCodec.trustedPeerCertSha256(it) }
        val serverSocket = SelfSignedTls.newServerSocket(port, bindAddress, device, pinnedClientCert)
        serverSocket.use { listener: SSLServerSocket ->
            onBound?.invoke()
            listener.soTimeout = timeoutMs
            val socket =
                try {
                    listener.accept() as SSLSocket
                } catch (_: SocketTimeoutException) {
                    throw SyncProtocolException("sync timeout: no peer connected")
                }
            if (!isPrivatePeer(socket.inetAddress)) {
                runCatching { socket.close() }
                throw SyncProtocolException("sync peer must be on a private/local network")
            }
            socket.use { sslSocket ->
                sslSocket.soTimeout = minOf(timeoutMs, 10_000)
                return runServerSession(sslSocket, localRecords, pin, device)
            }
        }
    }

    internal fun runClientSession(
        socket: SSLSocket,
        localRecords: List<SyncRecord>,
        pin: String,
        device: SyncDeviceState,
    ): SyncSessionOutcome {
        val local = sanitizeRecords(localRecords)
        val identity = identityFromDevice(device)
        val handshakeDeadline = System.nanoTime() + HANDSHAKE_TIMEOUT_NANOS
        val clientNonce = randomBytes(16)
        val clientEcdhPrivate = X25519.generatePrivateKey(random)
        val clientEcdhPublic = X25519.publicKey(clientEcdhPrivate)
        val clientHello =
            ClientHelloDto(
                nonce = clientNonce.toIntList(),
                publicKey = identity.publicKey.toIntList(),
                ecdhPublicKey = clientEcdhPublic.toIntList(),
                signature =
                    sign(
                        identity.privateKey,
                        clientHelloMessage(clientNonce, identity.publicKey, clientEcdhPublic),
                    ).toIntList(),
            )
        writeFrame(socket.outputStream, json.encodeToString(ClientHelloDto.serializer(), clientHello).toByteArray(StandardCharsets.UTF_8))

        val serverHello =
            json.decodeFromString(
                ServerHelloDto.serializer(),
                String(readFrame(socket.inputStream, MAX_HANDSHAKE_BYTES, handshakeDeadline), StandardCharsets.UTF_8),
            )
        val echoNonce = serverHello.echoNonce.toBytesExact(16, "echo_nonce")
        if (!echoNonce.contentEquals(clientNonce)) {
            throw SyncProtocolException("pairing nonce echo mismatch")
        }
        val serverNonce = serverHello.nonce.toBytesExact(16, "nonce")
        val serverPublicKey = serverHello.publicKey.toBytesExact(32, "public_key")
        if (serverPublicKey.contentEquals(identity.publicKey)) {
            throw SyncProtocolException("reflected pairing key rejected")
        }
        verifyTrustedPeer(device, serverPublicKey)
        val serverEcdhPublic = serverHello.ecdhPublicKey.toBytesExact(32, "ecdh_public_key")
        if (serverEcdhPublic.contentEquals(clientEcdhPublic)) {
            throw SyncProtocolException("reflected ecdh key rejected")
        }
        val serverSignature = serverHello.signature.toBytesExact(64, "signature")
        val transcript =
            transcript(
                clientNonce,
                serverNonce,
                identity.publicKey,
                serverPublicKey,
                clientEcdhPublic,
                serverEcdhPublic,
            )
        if (!verify(serverPublicKey, serverHelloMessage(transcript), serverSignature)) {
            throw SyncProtocolException("pairing handshake verification failed")
        }
        val key = derivePinKey(pin, transcript, PIN_ITERATIONS)
        val clientProof = proof(key, "client-proof", transcript)
        writeFrame(
            socket.outputStream,
            json.encodeToString(ProofDto.serializer(), ProofDto(clientProof.toIntList())).toByteArray(StandardCharsets.UTF_8),
        )
        val serverProof =
            json.decodeFromString(
                ProofDto.serializer(),
                String(readFrame(socket.inputStream, MAX_HANDSHAKE_BYTES, handshakeDeadline), StandardCharsets.UTF_8),
            )
        if (!constantTimeEquals(proof(key, "server-proof", transcript), serverProof.proof.toBytesAny("proof"))) {
            throw SyncProtocolException("pairing PIN rejected by server proof")
        }

        val sharedSecret = X25519.sharedSecret(clientEcdhPrivate, serverEcdhPublic)
        if (sharedSecret.all { it.toInt() == 0 }) {
            throw SyncProtocolException("invalid ecdh shared secret")
        }
        val passwordChars = payloadPassword(key, transcript, sharedSecret).toCharArray()
        try {
            val container =
                RshieldCrypto.encrypt(
                    RshieldMerge.encode(local).toByteArray(StandardCharsets.UTF_8),
                    passwordChars,
                    PAYLOAD_ITERATIONS,
                )
            writeFrame(socket.outputStream, container)
            val response = readFrame(socket.inputStream)
            val decrypted = String(RshieldCrypto.decrypt(response, passwordChars), StandardCharsets.UTF_8)
            val remote = sanitizeRecords(RshieldMerge.decode(decrypted))
            val merged = RshieldMerge.merge(remote, local)
            return SyncSessionOutcome(merged, serverPublicKey, SelfSignedTls.peerCertSha256(socket))
        } finally {
            passwordChars.fill('\u0000')
        }
    }

    internal fun runServerSession(
        socket: SSLSocket,
        localRecords: List<SyncRecord>,
        pin: String,
        device: SyncDeviceState,
    ): SyncSessionOutcome {
        val local = sanitizeRecords(localRecords)
        val identity = identityFromDevice(device)
        val handshakeDeadline = System.nanoTime() + HANDSHAKE_TIMEOUT_NANOS
        val clientHello =
            json.decodeFromString(
                ClientHelloDto.serializer(),
                String(readFrame(socket.inputStream, MAX_HANDSHAKE_BYTES, handshakeDeadline), StandardCharsets.UTF_8),
            )
        val clientNonce = clientHello.nonce.toBytesExact(16, "nonce")
        val clientPublicKey = clientHello.publicKey.toBytesExact(32, "public_key")
        if (clientPublicKey.contentEquals(identity.publicKey)) {
            throw SyncProtocolException("reflected pairing key rejected")
        }
        verifyTrustedPeer(device, clientPublicKey)
        val clientEcdhPublic = clientHello.ecdhPublicKey.toBytesExact(32, "ecdh_public_key")
        val clientSignature = clientHello.signature.toBytesExact(64, "signature")
        if (!verify(clientPublicKey, clientHelloMessage(clientNonce, clientPublicKey, clientEcdhPublic), clientSignature)) {
            throw SyncProtocolException("pairing handshake verification failed")
        }
        val serverNonce = randomBytes(16)
        val serverEcdhPrivate = X25519.generatePrivateKey(random)
        val serverEcdhPublic = X25519.publicKey(serverEcdhPrivate)
        if (serverEcdhPublic.contentEquals(clientEcdhPublic)) {
            throw SyncProtocolException("reflected ecdh key rejected")
        }
        val transcript =
            transcript(
                clientNonce,
                serverNonce,
                clientPublicKey,
                identity.publicKey,
                clientEcdhPublic,
                serverEcdhPublic,
            )
        val key = derivePinKey(pin, transcript, PIN_ITERATIONS)
        val serverHello =
            ServerHelloDto(
                nonce = serverNonce.toIntList(),
                echoNonce = clientNonce.toIntList(),
                publicKey = identity.publicKey.toIntList(),
                ecdhPublicKey = serverEcdhPublic.toIntList(),
                signature = sign(identity.privateKey, serverHelloMessage(transcript)).toIntList(),
            )
        writeFrame(
            socket.outputStream,
            json.encodeToString(ServerHelloDto.serializer(), serverHello).toByteArray(StandardCharsets.UTF_8),
        )

        val clientProof =
            json.decodeFromString(
                ProofDto.serializer(),
                String(readFrame(socket.inputStream, MAX_HANDSHAKE_BYTES, handshakeDeadline), StandardCharsets.UTF_8),
            )
        val expectedClientProof = proof(key, "client-proof", transcript)
        if (!constantTimeEquals(expectedClientProof, clientProof.proof.toBytesAny("proof"))) {
            throw SyncProtocolException("pairing PIN verification failed")
        }
        writeFrame(
            socket.outputStream,
            json
                .encodeToString(ProofDto.serializer(), ProofDto(proof(key, "server-proof", transcript).toIntList()))
                .toByteArray(StandardCharsets.UTF_8),
        )
        val sharedSecret = X25519.sharedSecret(serverEcdhPrivate, clientEcdhPublic)
        if (sharedSecret.all { it.toInt() == 0 }) {
            throw SyncProtocolException("invalid ecdh shared secret")
        }
        val passwordChars = payloadPassword(key, transcript, sharedSecret).toCharArray()
        try {
            val container = readFrame(socket.inputStream)
            val decrypted = String(RshieldCrypto.decrypt(container, passwordChars), StandardCharsets.UTF_8)
            val remote = sanitizeRecords(RshieldMerge.decode(decrypted))
            val merged = RshieldMerge.merge(local, remote)
            val response =
                RshieldCrypto.encrypt(
                    RshieldMerge.encode(merged).toByteArray(StandardCharsets.UTF_8),
                    passwordChars,
                    PAYLOAD_ITERATIONS,
                )
            writeFrame(socket.outputStream, response)
            return SyncSessionOutcome(merged, clientPublicKey, SelfSignedTls.peerCertSha256(socket))
        } finally {
            passwordChars.fill('\u0000')
        }
    }

    internal fun derivePinKey(
        pin: String,
        transcript: ByteArray,
        iterations: Int,
    ): ByteArray {
        val salt = sha256("roadshield-sync-pin-salt".toByteArray(StandardCharsets.US_ASCII) + transcript)
        val spec = PBEKeySpec(pin.toCharArray(), salt, iterations, 256)
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    internal fun proof(
        key: ByteArray,
        label: String,
        transcript: ByteArray,
    ): ByteArray = hmacSha256(key, label.toByteArray(StandardCharsets.US_ASCII) + transcript)

    internal fun payloadPassword(
        key: ByteArray,
        transcript: ByteArray,
        sharedSecret: ByteArray,
    ): String {
        val derived =
            hmacSha256(
                key,
                "roadshield-payload".toByteArray(StandardCharsets.US_ASCII) + transcript + sharedSecret,
            )
        return Base64
            .getUrlEncoder()
            .withoutPadding()
            .encodeToString(derived)
    }

    internal fun transcript(
        clientNonce: ByteArray,
        serverNonce: ByteArray,
        clientPublicKey: ByteArray,
        serverPublicKey: ByteArray,
        clientEcdhPublic: ByteArray,
        serverEcdhPublic: ByteArray,
    ): ByteArray =
        HANDSHAKE_LABEL.toByteArray(StandardCharsets.US_ASCII) +
            clientNonce +
            serverNonce +
            clientPublicKey +
            serverPublicKey +
            clientEcdhPublic +
            serverEcdhPublic

    internal fun clientHelloMessage(
        clientNonce: ByteArray,
        clientPublicKey: ByteArray,
        clientEcdhPublic: ByteArray,
    ): ByteArray =
        "client".toByteArray(StandardCharsets.US_ASCII) +
            clientNonce +
            clientPublicKey +
            clientEcdhPublic

    internal fun serverHelloMessage(transcript: ByteArray): ByteArray = "server".toByteArray(StandardCharsets.US_ASCII) + transcript

    internal fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    internal fun hmacSha256(
        key: ByteArray,
        data: ByteArray,
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    internal fun constantTimeEquals(
        left: ByteArray,
        right: ByteArray,
    ): Boolean {
        if (left.size != right.size) return false
        var difference = 0
        for (index in left.indices) {
            difference = difference or (left[index].toInt() xor right[index].toInt())
        }
        return difference == 0
    }

    private fun identityFromDevice(device: SyncDeviceState): Identity {
        val seed = SyncDeviceStateCodec.ed25519Seed(device)
        return try {
            val privateKey = EdDSAPrivateKey(EdDSAPrivateKeySpec(seed, curve))
            val publicKey = EdDSAPublicKey(EdDSAPublicKeySpec(privateKey.a, curve)).abyte
            Identity(privateKey, publicKey)
        } catch (_: RuntimeException) {
            throw SyncProtocolException("invalid sync identity")
        }
    }

    private fun verifyTrustedPeer(
        device: SyncDeviceState,
        observedPublicKey: ByteArray,
    ) {
        val trusted = device.trustedPeer ?: return
        val expected = SyncDeviceStateCodec.trustedPeerPublicKey(trusted)
        if (!constantTimeEquals(expected, observedPublicKey)) {
            throw SyncProtocolException("pairing peer is not trusted")
        }
    }

    private fun sign(
        privateKey: PrivateKey,
        message: ByteArray,
    ): ByteArray {
        val engine = EdDSAEngine()
        engine.initSign(privateKey)
        engine.update(message)
        return engine.sign()
    }

    private fun verify(
        publicKey: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean =
        runCatching {
            val key = EdDSAPublicKey(EdDSAPublicKeySpec(publicKey, curve))
            val engine = EdDSAEngine()
            engine.initVerify(key)
            engine.update(message)
            engine.verify(signature)
        }.getOrDefault(false)

    private fun isPrivatePeer(address: InetAddress): Boolean {
        if (address.isLoopbackAddress || address.isSiteLocalAddress || address.isLinkLocalAddress) {
            return true
        }
        return address is Inet6Address && (address.address[0].toInt() and 0xFE) == 0xFC
    }

    private fun randomBytes(size: Int): ByteArray = ByteArray(size).also(random::nextBytes)

    private fun ByteArray.toIntList(): List<Int> = map { it.toInt() and 0xFF }

    private fun List<Int>.toBytesAny(name: String): ByteArray {
        if (any { it !in 0..255 }) throw SyncProtocolException("invalid $name byte value")
        return ByteArray(size) { this[it].toByte() }
    }

    private fun List<Int>.toBytesExact(
        size: Int,
        name: String,
    ): ByteArray {
        val bytes = toBytesAny(name)
        if (bytes.size != size) throw SyncProtocolException("invalid $name length")
        return bytes
    }

    private fun writeFrame(
        output: OutputStream,
        payload: ByteArray,
    ) {
        if (payload.size > MAX_FRAME_BYTES) throw SyncProtocolException("frame too large")
        val header = ByteBuffer.allocate(4).putInt(payload.size).array()
        output.write(header)
        output.write(payload)
        output.flush()
    }

    private fun readFrame(
        input: InputStream,
        maxBytes: Int = MAX_FRAME_BYTES,
        deadlineNanos: Long? = null,
    ): ByteArray {
        val header = ByteArray(4)
        readFully(input, header, deadlineNanos)
        val length = ByteBuffer.wrap(header).int
        if (length < 0 || length > maxBytes) throw SyncProtocolException("frame too large")
        val payload = ByteArray(length)
        readFully(input, payload, deadlineNanos)
        return payload
    }

    private fun readFully(
        input: InputStream,
        buffer: ByteArray,
        deadlineNanos: Long? = null,
    ) {
        var offset = 0
        while (offset < buffer.size) {
            if (deadlineNanos != null && System.nanoTime() >= deadlineNanos) {
                throw SyncProtocolException("handshake timeout")
            }
            val read = input.read(buffer, offset, buffer.size - offset)
            if (read < 0) throw SyncProtocolException("unexpected end of stream")
            offset += read
        }
    }
}
