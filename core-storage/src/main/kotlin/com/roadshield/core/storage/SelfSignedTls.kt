package com.roadshield.core.storage

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Self-signed ECDSA P-256 certificates for the local Wi-Fi sync channel.
 * Device certificate and key come from [SyncDeviceState], so they stay stable across
 * sessions when persisted by [SyncIdentityStore]. Channel authentication is performed
 * by the PIN-derived HMAC proofs inside TLS 1.3 (see [SyncProtocol]); when a trusted
 * peer is pinned, the peer leaf certificate SHA-256 is additionally verified during
 * the TLS handshake (TOFU when the pin is absent).
 */
internal object SelfSignedTls {
    private const val KEY_ALIAS = "roadshield-sync"

    fun generateDeviceState(): SyncDeviceState {
        val seed = ByteArray(SyncDeviceStateCodec.ED25519_SEED_BYTES)
        SecureRandom().nextBytes(seed)
        val (privateKey, certificate) = generateSelfSigned()
        val state =
            SyncDeviceState(
                version = SyncDeviceState.CURRENT_VERSION,
                ed25519SeedB64 = Base64.getEncoder().encodeToString(seed),
                tlsCertDerB64 = Base64.getEncoder().encodeToString(certificate.encoded),
                tlsKeyPkcs8B64 = Base64.getEncoder().encodeToString(privateKey.encoded),
                trustedPeer = null,
            )
        seed.fill(0)
        return state
    }

    private fun sslContext(
        device: SyncDeviceState,
        pinnedPeerCertSha256: ByteArray?,
    ): SSLContext {
        val certificate = SyncDeviceStateCodec.tlsCertificate(device)
        val privateKey = SyncDeviceStateCodec.tlsPrivateKey(device)
        val keyStore = KeyStore.getInstance("PKCS12")
        keyStore.load(null, null)
        val password = randomPassword()
        try {
            keyStore.setKeyEntry(KEY_ALIAS, privateKey, password, arrayOf(certificate))
            val keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            keyManagerFactory.init(keyStore, password)
            val context = SSLContext.getInstance("TLS")
            context.init(
                keyManagerFactory.keyManagers,
                arrayOf<TrustManager>(PinnedTrustManager(pinnedPeerCertSha256)),
                SecureRandom(),
            )
            return context
        } finally {
            password.fill('\u0000')
        }
    }

    fun newServerSocket(
        port: Int,
        bindAddress: InetAddress? = null,
        device: SyncDeviceState = SyncDeviceState.ephemeral(),
        pinnedClientCertSha256: ByteArray? = null,
    ): SSLServerSocket {
        val factory = sslContext(device, pinnedClientCertSha256).serverSocketFactory
        val socket =
            (
                if (bindAddress != null) {
                    factory.createServerSocket(port, 50, bindAddress)
                } else {
                    factory.createServerSocket(port)
                }
            ) as SSLServerSocket
        socket.enabledProtocols = arrayOf("TLSv1.3")
        socket.needClientAuth = true
        return socket
    }

    fun connect(
        host: String,
        port: Int,
        timeoutMs: Int,
        device: SyncDeviceState = SyncDeviceState.ephemeral(),
        pinnedServerCertSha256: ByteArray? = null,
    ): SSLSocket {
        val factory = sslContext(device, pinnedServerCertSha256).socketFactory
        val raw = Socket()
        raw.tcpNoDelay = true
        try {
            raw.connect(InetSocketAddress(host, port), timeoutMs)
        } catch (error: Throwable) {
            runCatching { raw.close() }
            throw error
        }
        val socket = factory.createSocket(raw, host, port, true) as SSLSocket
        socket.enabledProtocols = arrayOf("TLSv1.3")
        socket.soTimeout = timeoutMs
        return socket
    }

    fun peerCertSha256(socket: SSLSocket): ByteArray {
        val chain = socket.session.peerCertificates
        if (chain.isEmpty()) throw SyncProtocolException("peer certificate is not available")
        return MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
    }

    private fun randomPassword(): CharArray {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        val password = Base64.getEncoder().encodeToString(bytes).toCharArray()
        bytes.fill(0)
        return password
    }

    private fun constantTimeEquals(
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

    private class PinnedTrustManager(
        pinnedPeerCertSha256: ByteArray?,
    ) : X509TrustManager {
        private val pinned: ByteArray? = pinnedPeerCertSha256?.copyOf()

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = verify(chain)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = verify(chain)

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()

        private fun verify(chain: Array<out X509Certificate>?) {
            val expected = pinned ?: return
            val leaf = chain?.firstOrNull() ?: throw CertificateException("peer certificate is missing")
            val actual = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
            if (!constantTimeEquals(actual, expected)) {
                throw CertificateException("pinned peer certificate mismatch")
            }
        }
    }

    private fun generateSelfSigned(): Pair<PrivateKey, X509Certificate> {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val keyPair = generator.generateKeyPair()
        val publicKey = keyPair.public as ECPublicKey
        val point =
            byteArrayOf(0x04) +
                fixed32(publicKey.w.affineX) +
                fixed32(publicKey.w.affineY)
        val algorithm = Der.sequence(Der.oid("1.2.840.10045.4.3.2"))
        val name =
            Der.sequence(
                Der.set(listOf(Der.sequence(Der.oid("2.5.4.3"), Der.utf8String("RoadShield Sync")))),
            )
        val validity =
            Der.sequence(
                Der.utcTime(Date(System.currentTimeMillis() - 24 * 3600_000L)),
                Der.utcTime(Date(System.currentTimeMillis() + 3650L * 24 * 3600_000L)),
            )
        val subjectPublicKeyInfo =
            Der.sequence(
                Der.sequence(Der.oid("1.2.840.10045.2.1"), Der.oid("1.2.840.10045.3.1.7")),
                Der.bitString(point),
            )
        val extensions =
            Der.explicit(
                3,
                Der.sequence(
                    Der.sequence(Der.oid("2.5.29.19"), Der.boolean(true), Der.octetString(Der.sequence(emptyList()))),
                    Der.sequence(
                        Der.oid("2.5.29.15"),
                        Der.boolean(true),
                        Der.octetString(Der.bitString(byteArrayOf(0x80.toByte()), unusedBits = 7)),
                    ),
                    Der.sequence(
                        Der.oid("2.5.29.37"),
                        Der.octetString(
                            Der.sequence(
                                Der.oid("1.3.6.1.5.5.7.3.1"),
                                Der.oid("1.3.6.1.5.5.7.3.2"),
                            ),
                        ),
                    ),
                    Der.sequence(
                        Der.oid("2.5.29.17"),
                        Der.octetString(
                            Der.sequence(listOf(Der.tlv(0x82, "roadshield-sync.local".toByteArray(Charsets.US_ASCII)))),
                        ),
                    ),
                ),
            )
        val serialBytes = ByteArray(16).also(SecureRandom()::nextBytes)
        val tbs =
            Der.sequence(
                listOf(
                    Der.explicit(0, Der.integer(BigInteger.valueOf(2))),
                    Der.integer(BigInteger(1, serialBytes)),
                    algorithm,
                    name,
                    validity,
                    name,
                    subjectPublicKeyInfo,
                    extensions,
                ),
            )
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(tbs)
        val signature = signer.sign()
        val certificateBytes = Der.sequence(listOf(tbs, algorithm, Der.bitString(signature)))
        val certificate =
            CertificateFactory
                .getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(certificateBytes)) as X509Certificate
        return keyPair.private to certificate
    }

    private fun fixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val unsigned = if (raw.size == 33 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
        require(unsigned.size <= 32) { "EC coordinate is larger than 32 bytes" }
        val out = ByteArray(32)
        System.arraycopy(unsigned, 0, out, 32 - unsigned.size, unsigned.size)
        return out
    }
}

internal object Der {
    fun tlv(
        tag: Int,
        content: ByteArray,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val length = content.size
        when {
            length < 128 -> out.write(length)
            length < 256 -> {
                out.write(0x81)
                out.write(length)
            }
            length < 65536 -> {
                out.write(0x82)
                out.write((length ushr 8) and 0xFF)
                out.write(length and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((length ushr 16) and 0xFF)
                out.write((length ushr 8) and 0xFF)
                out.write(length and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    fun concat(parts: List<ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        parts.forEach(out::write)
        return out.toByteArray()
    }

    fun sequence(parts: List<ByteArray>) = tlv(0x30, concat(parts))

    fun sequence(vararg parts: ByteArray) = sequence(parts.toList())

    fun set(parts: List<ByteArray>) = tlv(0x31, concat(parts))

    fun integer(value: BigInteger) = tlv(0x02, value.toByteArray())

    fun boolean(value: Boolean) = tlv(0x01, byteArrayOf(if (value) 0xFF.toByte() else 0))

    fun bitString(
        content: ByteArray,
        unusedBits: Int = 0,
    ) = tlv(0x03, byteArrayOf(unusedBits.toByte()) + content)

    fun octetString(content: ByteArray) = tlv(0x04, content)

    fun utf8String(value: String) = tlv(0x0C, value.toByteArray(Charsets.UTF_8))

    fun explicit(
        number: Int,
        content: ByteArray,
    ) = tlv(0xA0 + number, content)

    fun utcTime(date: Date): ByteArray {
        val format = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US)
        format.timeZone = TimeZone.getTimeZone("UTC")
        return tlv(0x17, format.format(date).toByteArray(Charsets.US_ASCII))
    }

    fun oid(dotted: String): ByteArray {
        val arcs = dotted.split('.').map { it.toInt() }
        val out = ByteArrayOutputStream()
        out.write(arcs[0] * 40 + arcs[1])
        for (arc in arcs.drop(2)) {
            val groups = ArrayDeque<Int>()
            var value = arc
            do {
                groups.addFirst(value and 0x7F)
                value = value ushr 7
            } while (value > 0)
            while (groups.isNotEmpty()) {
                val part = groups.removeFirst()
                out.write(if (groups.isEmpty()) part else part or 0x80)
            }
        }
        return tlv(0x06, out.toByteArray())
    }
}
