package com.roadshield.core.storage

import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import java.io.ByteArrayInputStream
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

@Serializable
data class TrustedSyncPeer(
    val ed25519PublicKeyB64: String,
    val tlsCertSha256B64: String,
    val pairedAtEpochSec: Long,
)

@Serializable
data class SyncDeviceState(
    val version: Int = 1,
    val ed25519SeedB64: String,
    val tlsCertDerB64: String,
    val tlsKeyPkcs8B64: String,
    val trustedPeer: TrustedSyncPeer? = null,
) {
    companion object {
        const val CURRENT_VERSION: Int = 1

        fun ephemeral(): SyncDeviceState = SelfSignedTls.generateDeviceState()
    }
}

/**
 * Keystore-backed sync device identity: long-lived Ed25519 pairing seed, self-signed
 * P-256 TLS certificate/key and optional pinned trusted peer. Corrupted stored state
 * raises a clear error instead of silently rotating the identity.
 */
class SyncIdentityStore(
    private val secrets: SecretStore,
    private val clockSec: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    @Synchronized
    fun load(): SyncDeviceState? {
        val stored = secrets.get(SecretKeys.SYNC_IDENTITY_STATE) ?: return null
        val state =
            try {
                json.decodeFromString(SyncDeviceState.serializer(), stored)
            } catch (_: SerializationException) {
                throw SyncProtocolException("stored sync identity is corrupted")
            } catch (_: IllegalArgumentException) {
                throw SyncProtocolException("stored sync identity is corrupted")
            }
        SyncDeviceStateCodec.validate(state)
        return state
    }

    @Synchronized
    fun ensureIdentity(): SyncDeviceState {
        load()?.let { return it }
        val state = SyncDeviceState.ephemeral()
        save(state)
        return state
    }

    @Synchronized
    fun rememberPeer(
        outcomePeerEd25519: ByteArray,
        outcomePeerCertSha256: ByteArray,
    ): SyncDeviceState {
        if (outcomePeerEd25519.size != SyncDeviceStateCodec.ED25519_PUBLIC_KEY_BYTES ||
            outcomePeerCertSha256.size != SyncDeviceStateCodec.CERT_SHA256_BYTES
        ) {
            throw SyncProtocolException("invalid sync peer identity")
        }
        val current = load() ?: throw SyncProtocolException("sync identity is not initialized")
        val updated =
            current.copy(
                trustedPeer =
                    TrustedSyncPeer(
                        ed25519PublicKeyB64 = SyncDeviceStateCodec.encode(outcomePeerEd25519),
                        tlsCertSha256B64 = SyncDeviceStateCodec.encode(outcomePeerCertSha256),
                        pairedAtEpochSec = clockSec(),
                    ),
            )
        save(updated)
        return updated
    }

    @Synchronized
    fun forgetPeer(): SyncDeviceState {
        val rotated = SyncDeviceState.ephemeral()
        save(rotated)
        return rotated
    }

    @Synchronized
    fun save(state: SyncDeviceState) {
        SyncDeviceStateCodec.validate(state)
        secrets.put(SecretKeys.SYNC_IDENTITY_STATE, json.encodeToString(SyncDeviceState.serializer(), state))
    }

    companion object {
        private val json =
            Json {
                ignoreUnknownKeys = true
                encodeDefaults = true
            }
    }
}

internal object SyncDeviceStateCodec {
    const val ED25519_SEED_BYTES: Int = 32
    const val ED25519_PUBLIC_KEY_BYTES: Int = 32
    const val CERT_SHA256_BYTES: Int = 32

    fun validate(state: SyncDeviceState) {
        if (state.version != SyncDeviceState.CURRENT_VERSION) {
            throw SyncProtocolException("unsupported sync identity version: ${state.version}")
        }
        ed25519Seed(state)
        tlsCertificate(state)
        tlsPrivateKey(state)
        state.trustedPeer?.let { peer ->
            trustedPeerPublicKey(peer)
            trustedPeerCertSha256(peer)
            if (peer.pairedAtEpochSec < 0) throw SyncProtocolException("invalid trusted peer timestamp")
        }
    }

    fun ed25519Seed(state: SyncDeviceState): ByteArray = decodeExact(state.ed25519SeedB64, ED25519_SEED_BYTES, "sync identity seed")

    fun tlsCertificate(state: SyncDeviceState): X509Certificate {
        val der = decode(state.tlsCertDerB64, "sync TLS certificate")
        if (der.isEmpty()) throw SyncProtocolException("sync TLS certificate is empty")
        return try {
            val certificate =
                CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(der)) as? X509Certificate
                    ?: throw SyncProtocolException("sync TLS certificate is invalid")
            certificate
        } catch (_: CertificateException) {
            throw SyncProtocolException("sync TLS certificate is invalid")
        }
    }

    fun tlsPrivateKey(state: SyncDeviceState): PrivateKey {
        val pkcs8 = decode(state.tlsKeyPkcs8B64, "sync TLS private key")
        if (pkcs8.isEmpty()) throw SyncProtocolException("sync TLS private key is empty")
        return try {
            KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        } catch (_: GeneralSecurityException) {
            throw SyncProtocolException("sync TLS private key is invalid")
        }
    }

    fun trustedPeerPublicKey(peer: TrustedSyncPeer): ByteArray =
        decodeExact(peer.ed25519PublicKeyB64, ED25519_PUBLIC_KEY_BYTES, "trusted peer public key")

    fun trustedPeerCertSha256(peer: TrustedSyncPeer): ByteArray =
        decodeExact(peer.tlsCertSha256B64, CERT_SHA256_BYTES, "trusted peer certificate hash")

    fun encode(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun decodeExact(
        value: String,
        size: Int,
        field: String,
    ): ByteArray {
        val bytes = decode(value, field)
        if (bytes.size != size) throw SyncProtocolException("invalid $field length")
        return bytes
    }

    private fun decode(
        value: String,
        field: String,
    ): ByteArray =
        try {
            Base64.getDecoder().decode(value)
        } catch (_: IllegalArgumentException) {
            throw SyncProtocolException("invalid $field encoding")
        }
}
