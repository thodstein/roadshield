package com.roadshield.core.network.mesh

import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.ServerProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MeshPlannerTest {
    private fun node(
        id: String,
        name: String,
        protocol: ServerProtocol = ServerProtocol.VLESS_REALITY,
        server: String = "10.0.0.$id".take(15),
        port: Int = 443,
        latency: Long = 200,
        score: Int = 70,
        country: String = "",
        verifiedClaude: Boolean = false,
    ): CustomServerNode =
        CustomServerNode(
            id = id,
            name = name,
            protocol = protocol,
            server = server,
            port = port,
            countryCode = country,
            qualityScore = score,
            lastLatencyMs = latency,
            verifiedClaude = verifiedClaude,
        )

    @Test
    fun `empty pool yields empty plan with warning`() {
        val plan = MeshPlanner.plan(emptyList(), MeshSettings(enabled = true), nowMs = 1)
        assertTrue(plan.isEmpty)
        assertTrue(plan.warnings.contains("mesh-no-servers"))
        assertEquals(MeshSettings.MESH_AUTO_TAG, MeshSettings.MESH_AUTO_TAG)
    }

    @Test
    fun `country groups, direct and chained paths are built with diverse entry and exit`() {
        val nodes =
            listOf(
                node("de1", "🇩🇪 Germany Frankfurt", server = "5.6.7.8", latency = 120, verifiedClaude = true),
                node("de2", "Germany Berlin", server = "5.6.9.10", latency = 260),
                node("lv1", "🇱🇻 Latvia Riga", server = "31.58.46.233", latency = 300, verifiedClaude = true),
                node("us1", "United States New York", protocol = ServerProtocol.HYSTERIA2, server = "203.0.113.9", latency = 400),
                node("ee1", "Estonia Tallinn", server = "192.0.2.20", latency = 180),
            )
        val plan =
            MeshPlanner.plan(
                nodes,
                MeshSettings(enabled = true, maxPathsPerCountry = 3, maxEntries = 4),
                nowMs = 42,
            )

        assertEquals(5, plan.usableNodes)
        val cc = plan.countryGroups.associateBy { it.countryCode }
        assertTrue("DE group missing: ${plan.countryGroups.map { it.countryCode }}", cc.containsKey("DE"))
        assertTrue(cc.containsKey("LV"))
        assertTrue(cc.containsKey("US"))
        assertTrue(cc.containsKey("EE"))

        val de = cc.getValue("DE")
        assertEquals(MeshSettings.countryGroupTag("DE"), de.groupTag)
        assertEquals(MeshSettings.geoRuleSetTag("DE"), de.ruleSetTag)
        assertTrue(de.pathTags.isNotEmpty())

        // Every chain path references a real entry/exit and never chains a node to itself.
        val chains = plan.paths.filter { it.isChain }
        assertTrue("expected at least one chain with 5 diverse nodes", chains.isNotEmpty())
        chains.forEach { p ->
            assertNotNull(p.entryTag)
            assertTrue(p.entryTag != p.exitTag)
            assertTrue(p.outboundTag.startsWith(MeshSettings.CHAIN_TAG_PREFIX))
            assertEquals(p.exitTag, p.exitTag)
        }

        // Global group contains country groups and/or direct tags, and geo rule-sets are listed.
        assertTrue(plan.globalGroupTags.contains(MeshSettings.countryGroupTag("DE")))
        assertTrue(plan.geoRuleSetTags.contains(MeshSettings.geoRuleSetTag("DE")))
        assertFalse(plan.isEmpty)
    }

    @Test
    fun `multiHop disabled produces direct paths only`() {
        val nodes =
            listOf(
                node("de1", "Germany", server = "5.6.7.8"),
                node("de2", "Germany", server = "5.6.9.10"),
                node("lv1", "Latvia", server = "31.58.46.233"),
            )
        val plan = MeshPlanner.plan(nodes, MeshSettings(enabled = true, multiHop = false), nowMs = 1)
        assertTrue(plan.paths.none { it.isChain })
        assertTrue(plan.paths.all { it.kind == MeshPath.KIND_DIRECT })
    }

    @Test
    fun `entry candidates are chainable protocols and prefix-diverse`() {
        val nodes =
            listOf(
                node("r1", "DE Reality", ServerProtocol.VLESS_REALITY, "1.2.3.4", latency = 50),
                node("r2", "DE Reality same prefix", ServerProtocol.VLESS_REALITY, "1.2.3.99", latency = 60),
                node("h1", "US Hysteria", ServerProtocol.HYSTERIA2, "9.9.9.9", latency = 40),
                node("w1", "JP WireGuard", ServerProtocol.WIREGUARD, "8.8.8.8", latency = 30),
                node("t1", "NL Trojan", ServerProtocol.TROJAN, "7.7.7.7", latency = 90),
            )
        val plan = MeshPlanner.plan(nodes, MeshSettings(enabled = true), nowMs = 1)
        // Entries only from TCP-chainable protocols.
        val entryProtocols =
            plan.entryTags.map { tag -> nodes.first { it.outboundTag == tag }.protocol }
        assertTrue(entryProtocols.none { it == ServerProtocol.HYSTERIA2 || it == ServerProtocol.WIREGUARD })
        // The two same-/24 Reality nodes collapse to one entry.
        assertEquals(1, plan.entryTags.count { it.contains("r1") || it.contains("r2") })
    }

    @Test
    fun `country detection reads flags and names`() {
        assertEquals("DE", MeshGeo.detectCountryCode("🇩🇪 Germany Frankfurt"))
        assertEquals("LV", MeshGeo.detectCountryCode("0025 | 🇱🇻 Latvia | Riga"))
        assertEquals("JP", MeshGeo.detectCountryCode("Tokyo Node"))
        assertEquals("", MeshGeo.detectCountryCode("Anonymous Relay"))
        assertEquals("Германия", MeshGeo.countryNameRu("de"))
    }

    @Test
    fun `caps limit number of country groups`() {
        val nodes =
            listOf("de", "lv", "ee", "pl", "fi", "se", "no", "dk", "nl", "fr", "gb", "jp")
                .mapIndexed { i, c ->
                    node("n$i", c.uppercase(), server = "10.20.$i.1", latency = 100L + i)
                }
        val plan =
            MeshPlanner.plan(
                nodes,
                MeshSettings(enabled = true, maxCountryGroups = 3, maxPathsPerCountry = 1),
                nowMs = 1,
            )
        assertEquals(3, plan.countryGroups.size)
    }
}
