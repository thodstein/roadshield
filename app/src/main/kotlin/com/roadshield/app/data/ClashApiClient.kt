package com.roadshield.app.data

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.net.URLEncoder
import java.util.concurrent.TimeUnit

/**
 * Thin, blocking client for the loopback Clash API exposed by the in-process sing-box/libbox
 * instance. All calls are short-lived and must be invoked from an IO dispatcher.
 *
 * The client only talks to 127.0.0.1 and always sends the per-profile Clash secret. It is the
 * single place that knows Clash endpoint shapes, so the watchdog, repository and UI do not
 * duplicate URL/JSON handling.
 */
class ClashApiClient(
    private val port: Int,
    private val secret: String,
    private val http: OkHttpClient = defaultHttpClient(),
) {
    private val baseUrl = "http://127.0.0.1:$port"

    private fun Request.Builder.auth(): Request.Builder = if (secret.isNotBlank()) header("Authorization", "Bearer $secret") else this

    /** Measures one outbound/tag. Returns delay ms, or null when the probe failed/timed out. */
    fun probeDelay(
        tag: String,
        probeUrl: String = DEFAULT_PROBE_URL,
        timeoutMs: Int = 4_000,
    ): Int? {
        val encodedTag = URLEncoder.encode(tag, "UTF-8")
        val encodedUrl = URLEncoder.encode(probeUrl, "UTF-8")
        val request =
            Request
                .Builder()
                .url("$baseUrl/proxies/$encodedTag/delay?timeout=$timeoutMs&url=$encodedUrl")
                .auth()
                .build()
        return runCatching {
            http.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return@use null
                val body = response.body?.string().orEmpty()
                val json = runCatching { JSONObject(body) }.getOrNull() ?: return@use null
                // sing-box returns {"delay": 123}; some cores return {"delay": 0} on failure.
                json.optInt("delay", -1).takeIf { it > 0 }
            }
        }.getOrNull()
    }

    /**
     * Triggers a delay test for every member of a group (urltest/selector). Returns the parsed
     * tag -> delay map (only positive delays). A failed request returns an empty map.
     */
    fun testGroup(
        group: String,
        probeUrl: String = DEFAULT_PROBE_URL,
        timeoutMs: Int = 4_500,
    ): Map<String, Int> {
        val encodedGroup = URLEncoder.encode(group, "UTF-8")
        val encodedUrl = URLEncoder.encode(probeUrl, "UTF-8")
        val request =
            Request
                .Builder()
                .url("$baseUrl/group/$encodedGroup/delay?timeout=$timeoutMs&url=$encodedUrl")
                .auth()
                .build()
        return runCatching {
            http.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return@use emptyMap()
                val body = response.body?.string().orEmpty()
                val json = runCatching { JSONObject(body) }.getOrNull() ?: return@use emptyMap()
                buildMap {
                    json.keys().forEach { key ->
                        val value = json.opt(key)
                        val delay =
                            when (value) {
                                is Number -> value.toInt()
                                is JSONObject -> value.optInt("delay", -1)
                                else -> -1
                            }
                        if (delay > 0) put(key, delay)
                    }
                }
            }
        }.getOrElse { emptyMap() }
    }

    /** Current selection (`now`) of a selector/group, or null when unavailable. */
    fun currentNode(group: String): String? {
        val encodedGroup = URLEncoder.encode(group, "UTF-8")
        val request =
            Request
                .Builder()
                .url("$baseUrl/proxies/$encodedGroup")
                .auth()
                .build()
        return runCatching {
            http.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return@use null
                val body = response.body?.string().orEmpty()
                JSONObject(body).optString("now").takeIf { it.isNotBlank() }
            }
        }.getOrNull()
    }

    /** Lists member tags of a group/selector. */
    fun groupMembers(group: String): List<String> {
        val encodedGroup = URLEncoder.encode(group, "UTF-8")
        val request =
            Request
                .Builder()
                .url("$baseUrl/proxies/$encodedGroup")
                .auth()
                .build()
        return runCatching {
            http.newCall(request).execute().use { response ->
                if (!response.isSuccessful) return@use emptyList()
                val body = response.body?.string().orEmpty()
                val array = JSONObject(body).optJSONArray("all") ?: return@use emptyList()
                buildList {
                    for (i in 0 until array.length()) {
                        array.optString(i).takeIf { it.isNotBlank() }?.let { add(it) }
                    }
                }
            }
        }.getOrElse { emptyList() }
    }

    /** Switches a selector outbound to [node]. Returns true when the core accepted the change. */
    fun selectNode(
        group: String,
        node: String,
    ): Boolean {
        val encodedGroup = URLEncoder.encode(group, "UTF-8")
        val payload = JSONObject().put("name", node).toString()
        val request =
            Request
                .Builder()
                .url("$baseUrl/proxies/$encodedGroup")
                .put(payload.toRequestBody(JSON_MEDIA))
                .auth()
                .build()
        return runCatching { http.newCall(request).execute().use { it.isSuccessful } }.getOrDefault(false)
    }

    companion object {
        const val DEFAULT_PROBE_URL = "https://detectportal.firefox.com/canonical.html"
        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()

        fun defaultHttpClient(): OkHttpClient =
            OkHttpClient
                .Builder()
                .connectTimeout(2, TimeUnit.SECONDS)
                .readTimeout(7, TimeUnit.SECONDS)
                .writeTimeout(3, TimeUnit.SECONDS)
                .retryOnConnectionFailure(true)
                .build()
    }
}
