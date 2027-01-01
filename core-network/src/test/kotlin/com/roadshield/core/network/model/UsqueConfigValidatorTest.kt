package com.roadshield.core.network.model

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UsqueConfigValidatorTest {
    private val valid =
        """
        {
          "private_key": "${"A".repeat(120)}",
          "endpoint_v4": "162.159.198.2",
          "endpoint_v6": "2606:4700:103::2",
          "endpoint_h2_v4": "162.159.198.2",
          "endpoint_h2_v6": "",
          "endpoint_pub_key": "-----BEGIN PUBLIC KEY-----\n${"B".repeat(60)}\n-----END PUBLIC KEY-----\n",
          "id": "device-12345678",
          "access_token": "token-12345678",
          "ipv4": "172.16.0.2",
          "ipv6": "2606:4700:110:8920:1288:26fc:a4c2:5c08"
        }
        """.trimIndent()

    @Test
    fun `accepts a registered usque config`() {
        assertTrue(UsqueConfigValidator.validate(valid).toString(), UsqueConfigValidator.isValid(valid))
    }

    @Test
    fun `rejects placeholders malformed ip and missing fields`() {
        assertTrue(UsqueConfigValidator.validate("not json").isNotEmpty())
        assertTrue(UsqueConfigValidator.validate("").isNotEmpty())
        assertFalse(UsqueConfigValidator.isValid(valid.replace("162.159.198.2", "<ENDPOINT>")))
        assertFalse(UsqueConfigValidator.isValid(valid.replace("172.16.0.2", "999.1.1.1")))
        assertFalse(
            UsqueConfigValidator.isValid(valid.replace("\"private_key\": \"AAAA", "\"private_key\": \"<")),
        )
        assertFalse(UsqueConfigValidator.isValid(valid.replace("\"access_token\": \"token-12345678\",", "")))
        assertFalse(UsqueConfigValidator.isValid(valid.replace("\"ipv6\": \"2606:4700:110:8920:1288:26fc:a4c2:5c08\"", "\"ipv6\": \"\"")))
    }
}
