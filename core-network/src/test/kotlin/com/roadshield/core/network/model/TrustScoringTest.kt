package com.roadshield.core.network.model

import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TrustScoringTest {
    private fun node(
        sourceFeed: String = "",
        pinned: Boolean = false,
        trustTier: NodeTrustTier = NodeTrustTier.UNKNOWN,
        port: Int = 8388,
    ): CustomServerNode =
        CustomServerNode(
            id = "trust-node-1",
            name = "Trust test node",
            protocol = ServerProtocol.SHADOWSOCKS,
            server = "198.51.100.10",
            port = port,
            ssMethod = "aes-256-gcm",
            uuidOrPassword = "p",
            sourceFeed = sourceFeed,
            pinned = pinned,
            trustTier = trustTier,
        )

    @Test
    fun `trustTierFor classifies pinned mass private and curated branches`() {
        // An explicit user pin wins even for a mass feed.
        assertEquals(NodeTrustTier.PINNED, ServerQualityScorer.trustTierFor("igareck-black", true))
        assertEquals(NodeTrustTier.PINNED, ServerQualityScorer.trustTierFor(null, true))

        // Huge mass-scraped public pools (exact ids and versioned/prefixed feed ids).
        listOf(
            "aneek0-goida",
            "igareck-black",
            "igareck-black-mobile",
            "whoahaow-bypass",
            "kort0881",
            "kort0881-vless",
            "igareck-multi-all",
        ).forEach { feed ->
            assertEquals(feed, NodeTrustTier.PUBLIC_MASS_FEED, ServerQualityScorer.trustTierFor(feed, false))
        }

        // Manually imported / private relay nodes, including blank and null feeds.
        listOf("", null, "custom", "custom-home", "manual", "manual-1", "relay-eu").forEach { feed ->
            assertEquals("$feed", NodeTrustTier.PRIVATE_RELAY, ServerQualityScorer.trustTierFor(feed, false))
        }

        // Everything else is a curated feed.
        listOf(
            "flarefeed-ru",
            "slxkware-white",
            "zieng-lite",
            "zieng-universal",
            "barry-far-sub1",
            "some-unknown-feed",
        ).forEach { feed ->
            assertEquals(feed, NodeTrustTier.CURATED_FEED, ServerQualityScorer.trustTierFor(feed, false))
        }
    }

    @Test
    fun `pinned node scores higher than identical unpinned node`() {
        val unpinned = node()
        val pinned = node(pinned = true)

        val unpinnedScore = ServerQualityScorer.score(unpinned, -1L)
        val pinnedScore = ServerQualityScorer.score(pinned, -1L)

        // SHADOWSOCKS base 18 + PRIVATE_RELAY bonus 8 = 26.
        assertEquals(26, unpinnedScore)
        // Same node pinned: base 18 + PINNED bonus 12 = 30.
        assertEquals(30, pinnedScore)
        assertTrue(pinnedScore > unpinnedScore)
    }

    @Test
    fun `mass public feed is penalized against curated and private relays`() {
        // zieng-universal is curated but intentionally absent from COMPACT_FEED_IDS,
        // so this isolates the trust-tier adjustment.
        val curated = node(sourceFeed = "zieng-universal")
        val mass = node(sourceFeed = "igareck-black")
        val privateRelay = node(sourceFeed = "relay-home")

        val curatedScore = ServerQualityScorer.score(curated, -1L)
        val massScore = ServerQualityScorer.score(mass, -1L)
        val privateScore = ServerQualityScorer.score(privateRelay, -1L)

        assertEquals(18, curatedScore)
        assertEquals(12, massScore)
        assertEquals(26, privateScore)
        assertTrue(massScore < curatedScore)
        assertTrue(massScore < privateScore)
    }

    @Test
    fun `pinned mass feed node receives pinned bonus instead of mass penalty`() {
        val pinnedMass = node(sourceFeed = "igareck-black", pinned = true)
        assertEquals(30, ServerQualityScorer.score(pinnedMass, -1L))
    }

    @Test
    fun `explicit persisted trust tier is honored by effectiveTier and scoring`() {
        val massByFeed = node(sourceFeed = "igareck-black")
        assertEquals(NodeTrustTier.PUBLIC_MASS_FEED, ServerQualityScorer.effectiveTrustTier(massByFeed))

        val overridden = node(sourceFeed = "igareck-black", trustTier = NodeTrustTier.PRIVATE_RELAY)
        assertEquals(NodeTrustTier.PRIVATE_RELAY, ServerQualityScorer.effectiveTrustTier(overridden))
        // Explicit non-UNKNOWN tier drives scoring when the node is not pinned.
        assertEquals(26, ServerQualityScorer.score(overridden, -1L))

        // A pin still overrides a conflicting persisted tier.
        val pinnedOverride =
            node(sourceFeed = "igareck-black", pinned = true, trustTier = NodeTrustTier.CURATED_FEED)
        assertEquals(NodeTrustTier.PINNED, ServerQualityScorer.effectiveTrustTier(pinnedOverride))
        assertEquals(30, ServerQualityScorer.score(pinnedOverride, -1L))
    }

    @Test
    fun `score always stays within zero to one hundred across tiers and ports`() {
        val feeds = listOf("", "custom-home", "flarefeed-ru", "igareck-black", "kort0881-vless")
        feeds.forEach { feed ->
            listOf(false, true).forEach { pinned ->
                listOf(80, 443, 8388).forEach { port ->
                    val score = ServerQualityScorer.score(node(sourceFeed = feed, pinned = pinned, port = port), 5000L)
                    assertTrue("score $score out of range for $feed/$pinned/$port", score in 0..100)
                }
            }
        }
    }

    @Test
    fun `new trustTier field defaults unknown and old json without it decodes`() {
        assertEquals(NodeTrustTier.UNKNOWN, node().trustTier)

        // Profile JSON serialized by older app versions has no trustTier field.
        val legacyJson =
            """{"id":"old-node-1","name":"Old Node","protocol":"SHADOWSOCKS","server":"198.51.100.10","port":8388}"""
        val decoded = Json.decodeFromString(CustomServerNode.serializer(), legacyJson)
        assertEquals(NodeTrustTier.UNKNOWN, decoded.trustTier)
        assertFalse(decoded.pinned)
        assertEquals("old-node-1", decoded.id)

        val explicit = node(trustTier = NodeTrustTier.PRIVATE_RELAY)
        val encoded = Json.encodeToString(CustomServerNode.serializer(), explicit)
        assertTrue(encoded.contains("PRIVATE_RELAY"))
        val reparsed = Json.decodeFromString(CustomServerNode.serializer(), encoded)
        assertEquals(NodeTrustTier.PRIVATE_RELAY, reparsed.trustTier)
    }

    @Test
    fun `ServerTrustPolicy exposes exact mass ids and classifies every feed branch`() {
        assertEquals(
            setOf(
                "aneek0-goida",
                "igareck-black",
                "igareck-black-mobile",
                "whoahaow-bypass",
                "kort0881",
                "igareck-multi-all",
            ),
            ServerTrustPolicy.MASS_FEED_IDS,
        )

        // A user pin wins over everything, including mass feeds and null feeds.
        assertEquals(NodeTrustTier.PINNED, ServerTrustPolicy.tierFor("igareck-black", true))
        assertEquals(NodeTrustTier.PINNED, ServerTrustPolicy.tierFor(null, true))

        // Mass feeds: exact id and versioned prefixes (dash and underscore).
        assertEquals(NodeTrustTier.PUBLIC_MASS_FEED, ServerTrustPolicy.tierFor("aneek0-goida", false))
        assertEquals(NodeTrustTier.PUBLIC_MASS_FEED, ServerTrustPolicy.tierFor("kort0881-vless", false))
        assertEquals(NodeTrustTier.PUBLIC_MASS_FEED, ServerTrustPolicy.tierFor("kort0881_v2", false))

        // User-owned imports and the user's own subscription lists are private relays.
        listOf(
            null,
            "",
            "   ",
            "custom",
            "custom-home",
            "manual",
            "manual-1",
            "relay-eu",
            "sub",
            "sub-0",
            "sub-12",
            "sub:abc",
        ).forEach { feed ->
            assertEquals("$feed", NodeTrustTier.PRIVATE_RELAY, ServerTrustPolicy.tierFor(feed, false))
        }

        // Built-in catalog feeds stay curated; the user-subscription prefix must not shadow them.
        listOf(
            "subzio-trojan",
            "subzio-hy2",
            "flarefeed-ru",
            "zieng-lite",
            "slxkware-white",
            "barry-far-sub1",
            "some-unknown-feed",
        ).forEach { feed ->
            assertEquals(feed, NodeTrustTier.CURATED_FEED, ServerTrustPolicy.tierFor(feed, false))
        }

        // The scorer's backward-compatible entry point delegates to the same policy result.
        listOf("igareck-black", "sub-3", "flarefeed-ru", null).forEach { feed ->
            assertEquals(
                feed,
                ServerTrustPolicy.tierFor(feed, false),
                ServerQualityScorer.trustTierFor(feed, false),
            )
        }
    }
}
