package com.roadshield.core.network.mesh

import com.roadshield.core.network.model.CustomServerNode
import com.roadshield.core.network.model.ServerProtocol

/**
 * Geo/topology helpers for the MeshVPN engine:
 * - country detection from flag emoji and free-text node names/regions;
 * - Russian display names for the countries the mesh can materialise;
 * - network-prefix grouping used to keep entry/exit diversity.
 *
 * The detector is offline and deterministic; online egress geo enrichment (ip-api/ipinfo)
 * only refines [CustomServerNode.countryCode] at probe time.
 */
object MeshGeo {
    private const val REGIONAL_HIGH_SURROGATE = 0xD83C
    private const val REGIONAL_LOW_BASE = 0xDDE6
    private const val REGIONAL_LOW_MAX = 0xDDFF

    private val NAME_PATTERNS: List<Pair<Regex, String>> =
        listOf(
            Regex("israel|tel aviv|jerusalem|хайф|израил", RegexOption.IGNORE_CASE) to "IL",
            Regex("estonia|tallinn|эстон|таллин", RegexOption.IGNORE_CASE) to "EE",
            Regex("canada|toronto|montreal|vancouver|канад", RegexOption.IGNORE_CASE) to "CA",
            Regex("germany|deutschland|frankfurt|falkenstein|berlin|munich|düsseldorf|дюссель|герман|франкфурт", RegexOption.IGNORE_CASE) to
                "DE",
            Regex("japan|tokyo|osaka|chiyoda|япон|токио", RegexOption.IGNORE_CASE) to "JP",
            Regex("netherlands|amsterdam|holland|нидерланд|амстердам", RegexOption.IGNORE_CASE) to "NL",
            Regex("united kingdom|britain|london|\\buk\\b|великобритан|лондон", RegexOption.IGNORE_CASE) to "GB",
            Regex("france|paris|франц|париж", RegexOption.IGNORE_CASE) to "FR",
            Regex("singapore|singapur|сингапур", RegexOption.IGNORE_CASE) to "SG",
            Regex(
                "united states|\\busa\\b|new york|los angeles|chicago|dallas|miami|seattle|san jose|сан-хосе|сша|америк",
                RegexOption.IGNORE_CASE,
            ) to
                "US",
            Regex("finland|helsinki|финлянд|хельсинки", RegexOption.IGNORE_CASE) to "FI",
            Regex("sweden|stockholm|швец|стокгольм", RegexOption.IGNORE_CASE) to "SE",
            Regex("poland|warsaw|польш|варшав", RegexOption.IGNORE_CASE) to "PL",
            Regex("turkey|türkiye|istanbul|турци|стамбул", RegexOption.IGNORE_CASE) to "TR",
            Regex("united arab|dubai|\\buae\\b|дубай|оаэ", RegexOption.IGNORE_CASE) to "AE",
            Regex("india|mumbai|инди|мумбаи", RegexOption.IGNORE_CASE) to "IN",
            Regex("australia|sydney|австрал|сидней", RegexOption.IGNORE_CASE) to "AU",
            Regex("korea|seoul|коре|сеул", RegexOption.IGNORE_CASE) to "KR",
            Regex("hong kong|гонконг", RegexOption.IGNORE_CASE) to "HK",
            Regex("brazil|são paulo|sao paulo|бразили", RegexOption.IGNORE_CASE) to "BR",
            Regex("switzerland|zurich|geneva|швейцар|цюрих|женев", RegexOption.IGNORE_CASE) to "CH",
            Regex("austria|vienna|австри|вен", RegexOption.IGNORE_CASE) to "AT",
            Regex("spain|madrid|barcelona|испани|мадрид|барселон", RegexOption.IGNORE_CASE) to "ES",
            Regex("italy|milan|rome|итали|милан|рим", RegexOption.IGNORE_CASE) to "IT",
            Regex("norway|oslo|норвег|осло", RegexOption.IGNORE_CASE) to "NO",
            Regex("denmark|copenhagen|дани|копенгаген", RegexOption.IGNORE_CASE) to "DK",
            Regex("ukraine|kyiv|kiev|украин|киев", RegexOption.IGNORE_CASE) to "UA",
            Regex("russia|moscow|spb|petersburg|росси|москв|петербург", RegexOption.IGNORE_CASE) to "RU",
            Regex("kazakhstan|almaty|казахстан|алматы", RegexOption.IGNORE_CASE) to "KZ",
            Regex("moldova|chisinau|молдов|кишин", RegexOption.IGNORE_CASE) to "MD",
            Regex("romania|bucharest|румын|бухарест", RegexOption.IGNORE_CASE) to "RO",
            Regex("bulgaria|sofia|болгар|софи", RegexOption.IGNORE_CASE) to "BG",
            Regex("czech|prague|чехи|праг", RegexOption.IGNORE_CASE) to "CZ",
            Regex("hungary|budapest|венгр|будапешт", RegexOption.IGNORE_CASE) to "HU",
            Regex("latvia|riga|латви|риг", RegexOption.IGNORE_CASE) to "LV",
            Regex("lithuania|vilnius|литв|вильнюс", RegexOption.IGNORE_CASE) to "LT",
            Regex("estonia|tallinn", RegexOption.IGNORE_CASE) to "EE",
            Regex("belgium|brussels|бельги|брюссел", RegexOption.IGNORE_CASE) to "BE",
            Regex("bosnia|sarajevo|босни", RegexOption.IGNORE_CASE) to "BA",
            Regex("serbia|belgrade|серби|белград", RegexOption.IGNORE_CASE) to "RS",
            Regex("croatia|zagreb|хорват|загреб", RegexOption.IGNORE_CASE) to "HR",
            Regex("greece|athens|грец|афин", RegexOption.IGNORE_CASE) to "GR",
            Regex("portugal|lisbon|португал|лиссабон", RegexOption.IGNORE_CASE) to "PT",
            Regex("ireland|dublin|ирланд|дублин", RegexOption.IGNORE_CASE) to "IE",
            Regex("iceland|reykjavik|исланд", RegexOption.IGNORE_CASE) to "IS",
            Regex("canada", RegexOption.IGNORE_CASE) to "CA",
            Regex("malaysia|kuala lumpur|малайзи", RegexOption.IGNORE_CASE) to "MY",
            Regex("thailand|bangkok|тайланд|бангкок", RegexOption.IGNORE_CASE) to "TH",
            Regex("vietnam|ho chi minh|вьетнам", RegexOption.IGNORE_CASE) to "VN",
            Regex("indonesia|jakarta|индонез|джакарт", RegexOption.IGNORE_CASE) to "ID",
            Regex("philippines|manila|филиппин", RegexOption.IGNORE_CASE) to "PH",
            Regex("new zealand|auckland|новая зеланд", RegexOption.IGNORE_CASE) to "NZ",
            Regex("mexico|mexico city|мексик", RegexOption.IGNORE_CASE) to "MX",
            Regex("argentina|buenos aires|аргентин", RegexOption.IGNORE_CASE) to "AR",
            Regex("chile|santiago|чили|сантьяго", RegexOption.IGNORE_CASE) to "CL",
            Regex("colombia|bogota|колумб", RegexOption.IGNORE_CASE) to "CO",
            Regex("peru|lima|перу", RegexOption.IGNORE_CASE) to "PE",
            Regex("south africa|johannesburg|африк", RegexOption.IGNORE_CASE) to "ZA",
            Regex("egypt|cairo|египет|каир", RegexOption.IGNORE_CASE) to "EG",
            Regex("nigeria|lagos|нигери", RegexOption.IGNORE_CASE) to "NG",
            Regex("kenya|nairobi|кени", RegexOption.IGNORE_CASE) to "KE",
            Regex("morocco|casablanca|марокк", RegexOption.IGNORE_CASE) to "MA",
        )

    private val COUNTRY_NAMES_RU: Map<String, String> =
        mapOf(
            "US" to "США",
            "DE" to "Германия",
            "NL" to "Нидерланды",
            "GB" to "Великобритания",
            "FR" to "Франция",
            "CA" to "Канада",
            "JP" to "Япония",
            "SG" to "Сингапур",
            "IL" to "Израиль",
            "EE" to "Эстония",
            "LV" to "Латвия",
            "LT" to "Литва",
            "PL" to "Польша",
            "FI" to "Финляндия",
            "SE" to "Швеция",
            "NO" to "Норвегия",
            "DK" to "Дания",
            "TR" to "Турция",
            "AE" to "ОАЭ",
            "IN" to "Индия",
            "AU" to "Австралия",
            "KR" to "Южная Корея",
            "HK" to "Гонконг",
            "BR" to "Бразилия",
            "CH" to "Швейцария",
            "AT" to "Австрия",
            "ES" to "Испания",
            "IT" to "Италия",
            "UA" to "Украина",
            "RU" to "Россия",
            "KZ" to "Казахстан",
            "MD" to "Молдова",
            "RO" to "Румыния",
            "BG" to "Болгария",
            "CZ" to "Чехия",
            "HU" to "Венгрия",
            "BE" to "Бельгия",
            "BA" to "Босния",
            "RS" to "Сербия",
            "HR" to "Хорватия",
            "GR" to "Греция",
            "PT" to "Португалия",
            "IE" to "Ирландия",
            "IS" to "Исландия",
            "MY" to "Малайзия",
            "TH" to "Таиланд",
            "VN" to "Вьетнам",
            "ID" to "Индонезия",
            "PH" to "Филиппины",
            "NZ" to "Новая Зеландия",
            "MX" to "Мексика",
            "AR" to "Аргентина",
            "CL" to "Чили",
            "CO" to "Колумбия",
            "PE" to "Перу",
            "ZA" to "ЮАР",
            "EG" to "Египет",
            "NG" to "Нигерия",
            "KE" to "Кения",
            "MA" to "Марокко",
            "LU" to "Люксембург",
            "CY" to "Кипр",
            "MT" to "Мальта",
            "SI" to "Словения",
            "SK" to "Словакия",
            "GE" to "Грузия",
            "AM" to "Армения",
            "AZ" to "Азербайджан",
            "CN" to "Китай",
            "TW" to "Тайвань",
            "KH" to "Камбоджа",
        )

    fun countryNameRu(code: String): String = COUNTRY_NAMES_RU[code.uppercase()] ?: code.uppercase().ifBlank { "Неизвестно" }

    /** Converts an ISO alpha-2 code to its flag emoji; returns a globe for invalid codes. */
    fun flagEmoji(code: String): String {
        val cc = code.trim().uppercase()
        if (cc.length != 2 || cc.any { it !in 'A'..'Z' }) return "🌐"
        val offset = 0x1F1E6 - 'A'.code
        return buildString {
            appendCodePoint(offset + cc[0].code)
            appendCodePoint(offset + cc[1].code)
        }
    }

    /** Standalone uppercase 2-letter tokens (e.g. "DE", "NL") used by feed/region labels. */
    private val BARE_CODE_REGEX = Regex("(?<![A-Za-z])[A-Z]{2}(?![A-Za-z])")

    private val KNOWN_COUNTRY_CODES: Set<String> =
        COUNTRY_NAMES_RU.keys + NAME_PATTERNS.map { it.second }

    /** Extracts an ISO-3166 alpha-2 code from flag emoji or free text; returns "" when unknown. */
    fun detectCountryCode(vararg texts: String?): String {
        for (text in texts) {
            if (text.isNullOrBlank()) continue
            flagCountryCode(text)?.let { return it }
            for ((regex, cc) in NAME_PATTERNS) {
                if (regex.containsMatchIn(text)) return cc
            }
            BARE_CODE_REGEX.findAll(text).forEach { match ->
                val token = match.value
                if (token in KNOWN_COUNTRY_CODES) return token
            }
        }
        return ""
    }

    /**
     * Decodes a pair of regional-indicator surrogate pairs (a flag emoji) using raw Char
     * arithmetic, avoiding `String.codePoints()` (Java 9 API) for minSdk 29 compatibility.
     */
    private fun flagCountryCode(text: String): String? {
        var i = 0
        while (i + 3 < text.length) {
            if (text[i].code == REGIONAL_HIGH_SURROGATE &&
                text[i + 2].code == REGIONAL_HIGH_SURROGATE &&
                text[i + 1].code in REGIONAL_LOW_BASE..REGIONAL_LOW_MAX &&
                text[i + 3].code in REGIONAL_LOW_BASE..REGIONAL_LOW_MAX
            ) {
                val a = text[i + 1].code - REGIONAL_LOW_BASE
                val b = text[i + 3].code - REGIONAL_LOW_BASE
                if (a in 0..25 && b in 0..25) {
                    return "${'A' + a}${'A' + b}"
                }
            }
            i++
        }
        return null
    }

    /** Country of a node: explicitly enriched [CustomServerNode.countryCode] wins, then name/region. */
    fun countryOf(node: CustomServerNode): String {
        val explicit = node.countryCode.trim().uppercase()
        if (explicit.length == 2) return explicit
        return detectCountryCode(node.name, node.region)
    }

    /** IPv4 /24 (or full host for domains/IPv6) used for entry/exit diversity. */
    fun networkPrefix(node: CustomServerNode): String {
        val host = node.server.substringBefore(':').trim()
        val parts = host.split('.')
        return if (parts.size == 4 && parts.all { it.toIntOrNull()?.let { v -> v in 0..255 } == true }) {
            "${parts[0]}.${parts[1]}.${parts[2]}.0/24"
        } else {
            host.lowercase()
        }
    }

    /**
     * Protocols whose outbound can carry a TCP dial to the next hop, i.e. can act as the
     * entry of a detour chain. All RoadShield TCP proxy protocols qualify; UDP-only
     * transports (Hysteria2/TUIC/WireGuard) are excluded because public servers rarely
     * permit the required UDP relay and nested UDP is unreliable.
     */
    fun isChainable(protocol: ServerProtocol): Boolean = protocol in CHAINABLE_PROTOCOLS

    private val CHAINABLE_PROTOCOLS =
        setOf(
            ServerProtocol.VLESS_REALITY,
            ServerProtocol.VLESS_WS,
            ServerProtocol.TROJAN,
            ServerProtocol.ANYTLS,
            ServerProtocol.SHADOWSOCKS,
            ServerProtocol.SOCKS5,
            ServerProtocol.HTTP_PROXY,
        )
}
