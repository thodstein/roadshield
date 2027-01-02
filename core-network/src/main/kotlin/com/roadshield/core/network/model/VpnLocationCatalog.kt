package com.roadshield.core.network.model

/**
 * One of the 20 permanent RoadShield location slots.
 *
 * Locations are stable product entities (city/country/flag) independent of the volatile public
 * node pool. [fallbackRegion] allows binding a nearby verified node when the exact country has
 * no live server right now.
 */
data class VpnLocation(
    val id: String,
    val city: String,
    val country: String,
    val countryCode: String,
    val flag: String,
    val region: String,
    val keywords: List<String>,
    val fallbackCodes: List<String>,
)

/** Resolved location with the best currently available node. */
data class LocationStatus(
    val location: VpnLocation,
    val node: CustomServerNode?,
    val latencyMs: Long,
    val exactMatch: Boolean,
) {
    val available: Boolean get() = node != null
}

/**
 * Permanent catalog of 20 VPN locations and deterministic binding to the live custom-server pool.
 *
 * The catalog never fabricates a server: a location is available only when a real imported/scanned
 * [CustomServerNode] matches its country/keywords or its regional fallback. Sorting prefers
 * exact-country, then verified fast nodes.
 */
object VpnLocationCatalog {
    const val LOCATION_COUNT: Int = 20

    val LOCATIONS: List<VpnLocation> =
        listOf(
            loc(
                "amsterdam",
                "Амстердам",
                "Нидерланды",
                "NL",
                "🇳🇱",
                "eu-west",
                listOf("amsterdam", "netherlands", "nl", "нидерланд", "голланд"),
                listOf("DE", "BE", "FR"),
            ),
            loc(
                "frankfurt",
                "Франкфурт",
                "Германия",
                "DE",
                "🇩🇪",
                "eu-west",
                listOf("frankfurt", "germany", "deutschland", "de", "герман"),
                listOf("NL", "AT", "CH"),
            ),
            loc(
                "helsinki",
                "Хельсинки",
                "Финляндия",
                "FI",
                "🇫🇮",
                "eu-north",
                listOf("helsinki", "finland", "fi", "финлянд"),
                listOf("EE", "SE"),
            ),
            loc(
                "tallinn",
                "Таллин",
                "Эстония",
                "EE",
                "🇪🇪",
                "eu-north",
                listOf("tallinn", "estonia", "ee", "эстон"),
                listOf("FI", "LV", "LT"),
            ),
            loc("riga", "Рига", "Латвия", "LV", "🇱🇻", "eu-north", listOf("riga", "latvia", "lv", "латви"), listOf("EE", "LT", "PL")),
            loc(
                "vilnius",
                "Вильнюс",
                "Литва",
                "LT",
                "🇱🇹",
                "eu-north",
                listOf("vilnius", "lithuania", "lt", "литв"),
                listOf("LV", "PL", "EE"),
            ),
            loc(
                "warsaw",
                "Варшава",
                "Польша",
                "PL",
                "🇵🇱",
                "eu-central",
                listOf("warsaw", "poland", "pl", "польш"),
                listOf("DE", "LT", "CZ"),
            ),
            loc(
                "stockholm",
                "Стокгольм",
                "Швеция",
                "SE",
                "🇸🇪",
                "eu-north",
                listOf("stockholm", "sweden", "se", "швец"),
                listOf("NO", "FI", "DK"),
            ),
            loc("oslo", "Осло", "Норвегия", "NO", "🇳🇴", "eu-north", listOf("oslo", "norway", "no", "норвег"), listOf("SE", "DK", "FI")),
            loc(
                "copenhagen",
                "Копенгаген",
                "Дания",
                "DK",
                "🇩🇰",
                "eu-north",
                listOf("copenhagen", "denmark", "dk", "дани"),
                listOf("SE", "DE", "NO"),
            ),
            loc(
                "london",
                "Лондон",
                "Великобритания",
                "GB",
                "🇬🇧",
                "eu-west",
                listOf("london", "united kingdom", "uk", "gb", "great britain", "britain", "англи", "великобритан"),
                listOf("IE", "NL", "FR"),
            ),
            loc(
                "paris",
                "Париж",
                "Франция",
                "FR",
                "🇫🇷",
                "eu-west",
                listOf("paris", "france", "fr", "франц"),
                listOf("NL", "DE", "BE", "CH"),
            ),
            loc(
                "zurich",
                "Цюрих",
                "Швейцария",
                "CH",
                "🇨🇭",
                "eu-central",
                listOf("zurich", "switzerland", "ch", "швейцар"),
                listOf("DE", "AT", "FR", "IT"),
            ),
            loc(
                "vienna",
                "Вена",
                "Австрия",
                "AT",
                "🇦🇹",
                "eu-central",
                listOf("vienna", "austria", "at", "австри"),
                listOf("DE", "CH", "IT", "CZ"),
            ),
            loc(
                "madrid",
                "Мадрид",
                "Испания",
                "ES",
                "🇪🇸",
                "eu-south",
                listOf("madrid", "spain", "es", "испан"),
                listOf("PT", "FR", "IT"),
            ),
            loc(
                "milan",
                "Милан",
                "Италия",
                "IT",
                "🇮🇹",
                "eu-south",
                listOf("milan", "italy", "it", "итали"),
                listOf("CH", "AT", "FR", "ES"),
            ),
            loc(
                "istanbul",
                "Стамбул",
                "Турция",
                "TR",
                "🇹🇷",
                "eu-south",
                listOf("istanbul", "turkey", "tr", "türkiye", "турц"),
                listOf("BG", "RO", "DE"),
            ),
            loc("singapore", "Сингапур", "Сингапур", "SG", "🇸🇬", "asia", listOf("singapore", "sg", "сингапур"), listOf("JP", "KR", "HK")),
            loc("tokyo", "Токио", "Япония", "JP", "🇯🇵", "asia", listOf("tokyo", "japan", "jp", "япон"), listOf("KR", "SG", "HK")),
            loc(
                "newyork",
                "Нью-Йорк",
                "США",
                "US",
                "🇺🇸",
                "us",
                listOf("new york", "nyc", "united states", "usa", "us", "америк", "сша"),
                listOf("US", "CA"),
            ),
        )

    init {
        require(LOCATIONS.size == LOCATION_COUNT) { "expected exactly $LOCATION_COUNT locations" }
        require(LOCATIONS.map { it.id }.distinct().size == LOCATION_COUNT) { "location ids must be unique" }
    }

    private fun loc(
        id: String,
        city: String,
        country: String,
        code: String,
        flag: String,
        region: String,
        keywords: List<String>,
        fallback: List<String>,
    ): VpnLocation =
        VpnLocation(
            id = id,
            city = city,
            country = country,
            countryCode = code,
            flag = flag,
            region = region,
            keywords = keywords,
            fallbackCodes = fallback,
        )

    /** Returns all 20 locations resolved against [nodes]; [latencyOf] supplies live ping latency. */
    fun resolve(
        nodes: List<CustomServerNode>,
        latencyOf: (CustomServerNode) -> Long? = { it.lastLatencyMs.takeIf { ms -> ms > 0 } },
    ): List<LocationStatus> {
        val candidates =
            nodes
                .filter { it.enabled && it.isSingboxSafe() }
                .distinctBy { it.server to it.port }
        return LOCATIONS.map { location ->
            val exact =
                candidates
                    .filter { matchesCountry(it, location) }
                    .sortedWith(nodeComparator(latencyOf))
                    .firstOrNull()
            if (exact != null) {
                return@map LocationStatus(
                    location = location,
                    node = exact,
                    latencyMs = latencyOf(exact) ?: -1L,
                    exactMatch = true,
                )
            }
            val fallback =
                candidates
                    .filter { node -> location.fallbackCodes.any { code -> code.equals(node.countryCode, true) } }
                    .sortedWith(nodeComparator(latencyOf))
                    .firstOrNull()
            LocationStatus(
                location = location,
                node = fallback,
                latencyMs = fallback?.let(latencyOf) ?: -1L,
                exactMatch = false,
            )
        }
    }

    private fun matchesCountry(
        node: CustomServerNode,
        location: VpnLocation,
    ): Boolean {
        if (node.countryCode.equals(location.countryCode, ignoreCase = true)) return true
        val haystack = "${node.name} ${node.region} ${node.server}".lowercase()
        return location.keywords.any { keyword ->
            val k = keyword.lowercase()
            // Short codes must match as standalone tokens; long names use substring matching.
            if (k.length <= 2) {
                Regex("(^|[^a-z0-9])" + Regex.escape(k) + "([^a-z0-9]|$)").containsMatchIn(haystack)
            } else {
                haystack.contains(k)
            }
        }
    }

    private fun nodeComparator(latencyOf: (CustomServerNode) -> Long?): Comparator<CustomServerNode> =
        compareByDescending<CustomServerNode> { node ->
            listOf(node.verifiedHf, node.verifiedClaude, node.verifiedTelegram, node.verifiedYoutube).count { it }
        }.thenByDescending { it.qualityScore }
            .thenBy { latencyOf(it) ?: Long.MAX_VALUE }
}
