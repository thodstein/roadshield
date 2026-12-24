package com.roadshield.core.storage

import kotlinx.serialization.json.Json
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class SyncIdentityStoreTest {
    private val stateKey = SecretKeys.SYNC_IDENTITY_STATE

    @Test
    fun `ensureIdentity creates stable persisted identity`() {
        val secrets = InMemorySecretStore()
        val store = SyncIdentityStore(secrets)
        assertNull(store.load())
        val first = store.ensureIdentity()
        assertNotNull(secrets.get(stateKey))
        assertEquals(first, store.load())
        assertEquals(first, store.ensureIdentity())
        assertEquals(first, SyncIdentityStore(secrets).load())
        assertNull(first.trustedPeer)
        assertEquals(32, decode(first.ed25519SeedB64).size)
        assertTrue(decode(first.tlsCertDerB64).isNotEmpty())
        assertTrue(decode(first.tlsKeyPkcs8B64).isNotEmpty())
    }

    @Test
    fun `rememberPeer stores peer key and certificate hash with timestamp`() {
        var now = 1_700_000_123L
        val secrets = InMemorySecretStore()
        val store = SyncIdentityStore(secrets) { now }
        val initial = store.ensureIdentity()
        val peerKey = ByteArray(32) { (0x10 + it).toByte() }
        val peerCert = ByteArray(32) { (0x80 + it).toByte() }
        val updated = store.rememberPeer(peerKey, peerCert)
        val trusted = requireNotNull(updated.trustedPeer)
        assertArrayEquals(peerKey, decode(trusted.ed25519PublicKeyB64))
        assertArrayEquals(peerCert, decode(trusted.tlsCertSha256B64))
        assertEquals(now, trusted.pairedAtEpochSec)
        assertEquals(updated, store.load())
        assertEquals(initial.ed25519SeedB64, updated.ed25519SeedB64)
        assertEquals(initial.tlsCertDerB64, updated.tlsCertDerB64)
        assertEquals(initial.tlsKeyPkcs8B64, updated.tlsKeyPkcs8B64)

        now = 1_700_000_900L
        val nextPeerKey = ByteArray(32) { (0x30 + it).toByte() }
        val nextPeerCert = ByteArray(32) { (0x90 + it).toByte() }
        val replaced = store.rememberPeer(nextPeerKey, nextPeerCert)
        val replacedTrust = requireNotNull(replaced.trustedPeer)
        assertEquals(now, replacedTrust.pairedAtEpochSec)
        assertArrayEquals(nextPeerKey, decode(replacedTrust.ed25519PublicKeyB64))
        assertArrayEquals(nextPeerCert, decode(replacedTrust.tlsCertSha256B64))
        assertEquals(replaced, store.load())
    }

    @Test
    fun `forgetPeer clears trust and rotates seed certificate and key`() {
        val store = SyncIdentityStore(InMemorySecretStore())
        val initial = store.ensureIdentity()
        val withPeer = store.rememberPeer(ByteArray(32) { 1.toByte() }, ByteArray(32) { 2.toByte() })
        assertNotNull(withPeer.trustedPeer)
        val rotated = store.forgetPeer()
        assertNull(rotated.trustedPeer)
        assertNotEquals(initial.ed25519SeedB64, rotated.ed25519SeedB64)
        assertNotEquals(initial.tlsCertDerB64, rotated.tlsCertDerB64)
        assertNotEquals(initial.tlsKeyPkcs8B64, rotated.tlsKeyPkcs8B64)
        assertEquals(rotated, store.load())
        assertEquals(rotated, store.ensureIdentity())
    }

    @Test
    fun `corrupted stored json raises error without silently regenerating`() {
        val secrets = InMemorySecretStore()
        val store = SyncIdentityStore(secrets)
        val damaged = "{not-json"
        secrets.put(stateKey, damaged)
        assertThrows(SyncProtocolException::class.java) { store.load() }
        assertThrows(SyncProtocolException::class.java) { store.ensureIdentity() }
        assertEquals(damaged, secrets.get(stateKey))
    }

    @Test
    fun `invalid stored identity fields are rejected on load`() {
        val valid = SyncIdentityStore(InMemorySecretStore()).ensureIdentity()
        val json = Json { encodeDefaults = true }
        val shortSeed = valid.copy(ed25519SeedB64 = b64(ByteArray(16)))
        assertCorruptedLoad(shortSeed, json)
        val badCert = valid.copy(tlsCertDerB64 = b64("not-a-certificate".toByteArray(Charsets.UTF_8)))
        assertCorruptedLoad(badCert, json)
        val badKey = valid.copy(tlsKeyPkcs8B64 = b64("not-a-key".toByteArray(Charsets.UTF_8)))
        assertCorruptedLoad(badKey, json)
        val badVersion = valid.copy(version = 99)
        assertCorruptedLoad(badVersion, json)
        val badPeerKey =
            valid.copy(
                trustedPeer =
                    TrustedSyncPeer(
                        ed25519PublicKeyB64 = b64(ByteArray(31) { it.toByte() }),
                        tlsCertSha256B64 = b64(ByteArray(32) { it.toByte() }),
                        pairedAtEpochSec = 10,
                    ),
            )
        assertCorruptedLoad(badPeerKey, json)
        val badPeerCert =
            valid.copy(
                trustedPeer =
                    TrustedSyncPeer(
                        ed25519PublicKeyB64 = b64(ByteArray(32) { it.toByte() }),
                        tlsCertSha256B64 = b64(ByteArray(31) { it.toByte() }),
                        pairedAtEpochSec = 10,
                    ),
            )
        assertCorruptedLoad(badPeerCert, json)
        val badPeerEncoding =
            valid.copy(
                trustedPeer =
                    TrustedSyncPeer(
                        ed25519PublicKeyB64 = "%%%not-base64%%%",
                        tlsCertSha256B64 = b64(ByteArray(32) { it.toByte() }),
                        pairedAtEpochSec = 10,
                    ),
            )
        assertCorruptedLoad(badPeerEncoding, json)
        val negativeTimestamp =
            valid.copy(
                trustedPeer =
                    TrustedSyncPeer(
                        ed25519PublicKeyB64 = b64(ByteArray(32) { it.toByte() }),
                        tlsCertSha256B64 = b64(ByteArray(32) { it.toByte() }),
                        pairedAtEpochSec = -5,
                    ),
            )
        assertCorruptedLoad(negativeTimestamp, json)
    }

    @Test
    fun `save validates state before storing`() {
        val secrets = InMemorySecretStore()
        val store = SyncIdentityStore(secrets)
        val valid = store.ensureIdentity()
        val before = secrets.get(stateKey)
        val invalid = valid.copy(ed25519SeedB64 = b64(ByteArray(31)))
        assertThrows(SyncProtocolException::class.java) { store.save(invalid) }
        assertEquals(before, secrets.get(stateKey))
    }

    @Test
    fun `rememberPeer requires initialized identity and exact peer lengths`() {
        val empty = SyncIdentityStore(InMemorySecretStore())
        assertThrows(SyncProtocolException::class.java) {
            empty.rememberPeer(ByteArray(32) { it.toByte() }, ByteArray(32) { it.toByte() })
        }
        val store = SyncIdentityStore(InMemorySecretStore())
        store.ensureIdentity()
        assertThrows(SyncProtocolException::class.java) { store.rememberPeer(ByteArray(31), ByteArray(32)) }
        assertThrows(SyncProtocolException::class.java) { store.rememberPeer(ByteArray(32), ByteArray(31)) }
        assertNull(store.load()?.trustedPeer)
    }

    private fun assertCorruptedLoad(
        state: SyncDeviceState,
        json: Json,
    ) {
        val secrets = InMemorySecretStore()
        val encoded = json.encodeToString(SyncDeviceState.serializer(), state)
        secrets.put(stateKey, encoded)
        val store = SyncIdentityStore(secrets)
        assertThrows(SyncProtocolException::class.java) { store.load() }
        assertEquals(encoded, secrets.get(stateKey))
    }

    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    private fun decode(value: String): ByteArray = Base64.getDecoder().decode(value)
}
