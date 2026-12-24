package com.roadshield.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.net.Inet4Address
import java.net.InetAddress

class LocalSyncAddressTest {
    private fun ipv4(
        a: Int,
        b: Int,
        c: Int,
        d: Int,
    ): Inet4Address = InetAddress.getByAddress(byteArrayOf(a.toByte(), b.toByte(), c.toByte(), d.toByte())) as Inet4Address

    private fun ipv6LinkLocal(): InetAddress = InetAddress.getByAddress(byteArrayOf(0xfe.toByte(), 0x80.toByte()) + ByteArray(14))

    @Test
    fun `select returns private ipv4 and ignores loopback public ipv6 and link-local`() {
        val candidates =
            listOf(
                "lo" to ipv4(127, 0, 0, 1),
                "wlan0" to ipv6LinkLocal(),
                "wlan0" to ipv4(8, 8, 8, 8),
                "wlan0" to ipv4(172, 32, 0, 1),
                "wlan0" to ipv4(169, 254, 10, 2),
                "wlan0" to ipv4(192, 168, 1, 23),
            )
        val selected = LocalSyncAddress.select(candidates)
        assertEquals("192.168.1.23", selected?.hostAddress)
    }

    @Test
    fun `select accepts all rfc1918 private ranges`() {
        val addresses =
            listOf(
                ipv4(10, 0, 0, 5),
                ipv4(172, 16, 0, 5),
                ipv4(172, 31, 255, 5),
                ipv4(192, 168, 43, 1),
            )
        addresses.forEach { address ->
            val selected = LocalSyncAddress.select(listOf("wlan0" to address))
            assertEquals(address.hostAddress, selected?.hostAddress)
        }
    }

    @Test
    fun `select ignores tunnel cellular and virtual interface names`() {
        val candidates =
            listOf(
                "tun0" to ipv4(10, 8, 0, 2),
                "tap0" to ipv4(10, 8, 0, 3),
                "wg0" to ipv4(10, 8, 0, 4),
                "tailscale0" to ipv4(10, 8, 0, 5),
                "rmnet_data0" to ipv4(10, 200, 1, 2),
                "ccmni0" to ipv4(10, 200, 1, 3),
                "dummy0" to ipv4(10, 8, 0, 6),
                "p2p-wlan0-0" to ipv4(192, 168, 49, 1),
                "v4-rmnet_data0" to ipv4(10, 200, 1, 4),
                "zt0" to ipv4(10, 8, 0, 7),
            )
        assertNull(LocalSyncAddress.select(candidates))

        val withAp = candidates + ("ap0" to ipv4(192, 168, 43, 1))
        assertEquals("192.168.43.1", LocalSyncAddress.select(withAp)?.hostAddress)
    }

    @Test
    fun `select prefers wifi and ethernet over generic private interfaces`() {
        val candidates =
            listOf(
                "br0" to ipv4(10, 0, 0, 2),
                "eth0" to ipv4(192, 168, 1, 50),
                "wlan0" to ipv4(192, 168, 1, 51),
            )
        assertEquals("192.168.1.51", LocalSyncAddress.select(candidates)?.hostAddress)
        assertEquals("192.168.1.50", LocalSyncAddress.select(candidates - candidates[2])?.hostAddress)
        assertEquals("10.0.0.2", LocalSyncAddress.select(listOf(candidates[0]))?.hostAddress)
    }

    @Test
    fun `select is deterministic regardless of candidate order`() {
        val candidates =
            listOf(
                "wlan1" to ipv4(192, 168, 1, 9),
                "wlan0" to ipv4(192, 168, 1, 8),
            )
        assertEquals("192.168.1.8", LocalSyncAddress.select(candidates)?.hostAddress)
        assertEquals("192.168.1.8", LocalSyncAddress.select(candidates.reversed())?.hostAddress)
    }

    @Test
    fun `select returns null when no eligible candidate exists`() {
        assertNull(LocalSyncAddress.select(emptyList()))
        assertNull(
            LocalSyncAddress.select(
                listOf(
                    "lo" to ipv4(127, 0, 0, 1),
                    "rmnet0" to ipv4(10, 1, 2, 3),
                    "wlan0" to ipv4(203, 0, 113, 10),
                ),
            ),
        )
    }
}
