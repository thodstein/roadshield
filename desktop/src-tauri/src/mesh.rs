//! MeshVPN (PsyMesh-style SmartRoute) deterministic core for RoadShield Desktop.
//!
//! Rust port of the Android/Kotlin modules
//! `com.roadshield.core.network.mesh.{MeshModels, MeshGeo, MeshPlanner}`.
//! The planner is pure: no I/O, no clock reads beyond the supplied `now_ms`, and
//! identical input produces identical output. Ranking, caps, ordering and tag
//! formats must stay in parity with Kotlin `MeshPlanner`.

use crate::servers::{score_node, CustomServerNode, ServerProtocol};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// Master outbound tag of the global mesh urltest group.
pub const MESH_AUTO_TAG: &str = "mesh-auto-out";
/// Prefix of materialised entry -> exit chain clone tags.
pub const CHAIN_TAG_PREFIX: &str = "mesh-chain-";
/// Prefix of bundled geoip rule-set tags.
pub const GEO_RULESET_PREFIX: &str = "rs-geoip-";

/// Countries for which RoadShield ships a verified `rs-geoip-<cc>.srs` rule-set.
/// Order is part of the contract (mirrors `MeshPlanner.BUNDLED_GEO_COUNTRIES`).
pub const BUNDLED_GEO_COUNTRIES: &[&str] = &[
    "us", "de", "nl", "gb", "fr", "ca", "jp", "sg", "il", "ee", "lv", "lt", "pl", "fi", "se", "no",
    "dk", "tr", "ae", "in", "au", "kr", "hk", "br", "ch", "at", "es", "it", "be", "ua", "cz", "ro",
];

const MAX_REASONABLE_LATENCY_MS: i64 = 15_000;

/// MeshVPN (SmartRoute) settings. Every field is additive with a safe default so
/// legacy profiles decode unchanged.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MeshSettings {
    /// Master switch for the MeshVPN one-button mode.
    pub enabled: bool,
    /// Per-destination-country exit selection via bundled geoip rule-sets.
    pub smart_exit: bool,
    /// Allow entry -> exit two-hop chains. When false only direct paths are used.
    pub multi_hop: bool,
    /// Maximum number of country exit groups materialised in the sing-box config.
    pub max_country_groups: u16,
    /// Maximum path outbounds (direct + chained) per country group.
    pub max_paths_per_country: u16,
    /// Number of fastest chain-entry candidates.
    pub max_entries: u16,
    /// Global fallback pool size (fastest paths outside country groups).
    pub max_global_paths: u16,
    /// Prefer nodes with verified service reachability when ranking exits.
    pub prefer_verified: bool,
    /// Re-probe the pool and rebuild the mesh automatically after feed refresh.
    pub auto_refresh: bool,
}

impl Default for MeshSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            smart_exit: true,
            multi_hop: true,
            max_country_groups: 14,
            max_paths_per_country: 3,
            max_entries: 5,
            max_global_paths: 8,
            prefer_verified: true,
            auto_refresh: true,
        }
    }
}

impl MeshSettings {
    /// Clamps every numeric cap into its accepted range (Kotlin `normalized()`).
    pub fn normalized(&self) -> Self {
        let mut next = self.clone();
        next.max_country_groups = self.max_country_groups.clamp(1, 40);
        next.max_paths_per_country = self.max_paths_per_country.clamp(1, 6);
        next.max_entries = self.max_entries.clamp(1, 10);
        next.max_global_paths = self.max_global_paths.clamp(1, 24);
        next
    }
}

/// A single materialised mesh path: either a direct node or an entry -> exit chain.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshPath {
    /// Stable config outbound tag (chain clone tag for chains, node tag for direct).
    pub outbound_tag: String,
    /// `"direct"` or `"chain"`.
    pub kind: String,
    /// Underlying exit node outbound tag (the node whose protocol reaches the destination).
    pub exit_tag: String,
    /// Entry node outbound tag for chains; `None` for direct paths.
    pub entry_tag: Option<String>,
    /// ISO-3166 alpha-2 country of the exit (upper case), or empty when unknown.
    pub country_code: String,
    /// Planner score (higher is better).
    pub score: i32,
    /// Estimated round-trip latency in milliseconds (-1 when unknown).
    pub estimated_rtt_ms: i64,
}

impl MeshPath {
    pub const KIND_DIRECT: &'static str = "direct";
    pub const KIND_CHAIN: &'static str = "chain";

    pub fn is_chain(&self) -> bool {
        self.kind == Self::KIND_CHAIN
    }
}

/// A country exit cluster: an urltest group plus the geoip rule-set that feeds it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshCountryGroup {
    pub country_code: String,
    pub country_name: String,
    pub group_tag: String,
    pub rule_set_tag: String,
    /// Outbound tags of the path members (direct nodes and/or chain clones).
    pub path_tags: Vec<String>,
    /// Number of distinct exit nodes represented.
    pub exit_count: usize,
}

/// Deterministic result of [`plan`]; consumed by config generators and UI status.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshPlan {
    pub enabled: bool,
    pub generated_at_ms: i64,
    pub total_candidates: usize,
    pub usable_nodes: usize,
    /// Ranked entry node outbound tags (fast, chainable).
    pub entry_tags: Vec<String>,
    pub paths: Vec<MeshPath>,
    pub country_groups: Vec<MeshCountryGroup>,
    /// Members of the global mesh-auto-out urltest group.
    pub global_group_tags: Vec<String>,
    /// Rule-set tags that must be declared (rs-geoip-xx).
    pub geo_rule_set_tags: Vec<String>,
    /// Non-fatal planning notes (empty pool, missing geo data, ...).
    pub warnings: Vec<String>,
}

impl MeshPlan {
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

/// Runtime mesh status surfaced to the UI (mirrors Kotlin `MeshStatus`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MeshStatus {
    pub active: bool,
    /// idle | discovering | probing | building | connected | degraded | error
    pub phase: String,
    pub total_tunnels: u32,
    pub live_tunnels: u32,
    pub chain_paths: u32,
    pub countries: u32,
    pub active_country_code: String,
    pub active_country_name: String,
    pub entry_name: String,
    pub exit_name: String,
    pub entry_country_code: String,
    pub exit_country_code: String,
    pub entry_latency_ms: i64,
    pub exit_latency_ms: i64,
    /// "direct" | "chain" | "".
    pub active_path_kind: String,
    pub message: String,
    pub last_updated_ms: i64,
}

impl Default for MeshStatus {
    fn default() -> Self {
        Self {
            active: false,
            phase: "idle".to_string(),
            total_tunnels: 0,
            live_tunnels: 0,
            chain_paths: 0,
            countries: 0,
            active_country_code: String::new(),
            active_country_name: String::new(),
            entry_name: String::new(),
            exit_name: String::new(),
            entry_country_code: String::new(),
            exit_country_code: String::new(),
            entry_latency_ms: -1,
            exit_latency_ms: -1,
            active_path_kind: String::new(),
            message: String::new(),
            last_updated_ms: 0,
        }
    }
}

impl MeshStatus {
    pub const PHASE_IDLE: &'static str = "idle";
    pub const PHASE_DISCOVERING: &'static str = "discovering";
    pub const PHASE_PROBING: &'static str = "probing";
    pub const PHASE_BUILDING: &'static str = "building";
    pub const PHASE_CONNECTED: &'static str = "connected";
    pub const PHASE_DEGRADED: &'static str = "degraded";
    pub const PHASE_ERROR: &'static str = "error";
}

/// `mesh-<cc>-auto`
pub fn country_group_tag(country_code: &str) -> String {
    format!("mesh-{}-auto", country_code.to_lowercase())
}

/// `rs-geoip-<cc>`
pub fn geo_rule_set_tag(country_code: &str) -> String {
    format!("{GEO_RULESET_PREFIX}{}", country_code.to_lowercase())
}

/// Lower-case set of the bundled geo countries (for [`plan`]'s `available_geo`).
pub fn bundled_geo_set() -> HashSet<String> {
    BUNDLED_GEO_COUNTRIES
        .iter()
        .map(|c| (*c).to_string())
        .collect()
}

/// Russian display names for the countries the mesh can materialise.
pub fn country_name_ru(code: &str) -> String {
    let cc = code.trim().to_uppercase();
    let name = match cc.as_str() {
        "US" => "США",
        "DE" => "Германия",
        "NL" => "Нидерланды",
        "GB" => "Великобритания",
        "FR" => "Франция",
        "CA" => "Канада",
        "JP" => "Япония",
        "SG" => "Сингапур",
        "IL" => "Израиль",
        "EE" => "Эстония",
        "LV" => "Латвия",
        "LT" => "Литва",
        "PL" => "Польша",
        "FI" => "Финляндия",
        "SE" => "Швеция",
        "NO" => "Норвегия",
        "DK" => "Дания",
        "TR" => "Турция",
        "AE" => "ОАЭ",
        "IN" => "Индия",
        "AU" => "Австралия",
        "KR" => "Южная Корея",
        "HK" => "Гонконг",
        "BR" => "Бразилия",
        "CH" => "Швейцария",
        "AT" => "Австрия",
        "ES" => "Испания",
        "IT" => "Италия",
        "UA" => "Украина",
        "RU" => "Россия",
        "KZ" => "Казахстан",
        "MD" => "Молдова",
        "RO" => "Румыния",
        "BG" => "Болгария",
        "CZ" => "Чехия",
        "HU" => "Венгрия",
        "BE" => "Бельгия",
        "BA" => "Босния",
        "RS" => "Сербия",
        "HR" => "Хорватия",
        "GR" => "Греция",
        "PT" => "Португалия",
        "IE" => "Ирландия",
        "IS" => "Исландия",
        "MY" => "Малайзия",
        "TH" => "Таиланд",
        "VN" => "Вьетнам",
        "ID" => "Индонезия",
        "PH" => "Филиппины",
        "NZ" => "Новая Зеландия",
        "MX" => "Мексика",
        "AR" => "Аргентина",
        "CL" => "Чили",
        "CO" => "Колумбия",
        "PE" => "Перу",
        "ZA" => "ЮАР",
        "EG" => "Египет",
        "NG" => "Нигерия",
        "KE" => "Кения",
        "MA" => "Марокко",
        "LU" => "Люксембург",
        "CY" => "Кипр",
        "MT" => "Мальта",
        "SI" => "Словения",
        "SK" => "Словакия",
        "GE" => "Грузия",
        "AM" => "Армения",
        "AZ" => "Азербайджан",
        "CN" => "Китай",
        "TW" => "Тайвань",
        "KH" => "Камбоджа",
        _ => "",
    };
    if !name.is_empty() {
        name.to_string()
    } else if cc.is_empty() {
        "Неизвестно".to_string()
    } else {
        cc
    }
}

/// (pattern, country) table ported from `MeshGeo.NAME_PATTERNS` in the same order.
/// Patterns use a tiny subset of regex syntax: literal alternation `a|b` and the
/// ASCII word-boundary token `\b` (the only metacharacters the Kotlin table uses).
const NAME_PATTERNS: &[(&str, &str)] = &[
    ("israel|tel aviv|jerusalem|хайф|израил", "IL"),
    ("estonia|tallinn|эстон|таллин", "EE"),
    ("canada|toronto|montreal|vancouver|канад", "CA"),
    ("germany|deutschland|frankfurt|falkenstein|berlin|munich|düsseldorf|дюссель|герман|франкфурт", "DE"),
    ("japan|tokyo|osaka|chiyoda|япон|токио", "JP"),
    ("netherlands|amsterdam|holland|нидерланд|амстердам", "NL"),
    ("united kingdom|britain|london|\\buk\\b|великобритан|лондон", "GB"),
    ("france|paris|франц|париж", "FR"),
    ("singapore|singapur|сингапур", "SG"),
    ("united states|\\busa\\b|new york|los angeles|chicago|dallas|miami|seattle|san jose|сан-хосе|сша|америк", "US"),
    ("finland|helsinki|финлянд|хельсинки", "FI"),
    ("sweden|stockholm|швец|стокгольм", "SE"),
    ("poland|warsaw|польш|варшав", "PL"),
    ("turkey|türkiye|istanbul|турци|стамбул", "TR"),
    ("united arab|dubai|\\buae\\b|дубай|оаэ", "AE"),
    ("india|mumbai|инди|мумбаи", "IN"),
    ("australia|sydney|австрал|сидней", "AU"),
    ("korea|seoul|коре|сеул", "KR"),
    ("hong kong|гонконг", "HK"),
    ("brazil|são paulo|sao paulo|бразили", "BR"),
    ("switzerland|zurich|geneva|швейцар|цюрих|женев", "CH"),
    ("austria|vienna|австри|вен", "AT"),
    ("spain|madrid|barcelona|испани|мадрид|барселон", "ES"),
    ("italy|milan|rome|итали|милан|рим", "IT"),
    ("norway|oslo|норвег|осло", "NO"),
    ("denmark|copenhagen|дани|копенгаген", "DK"),
    ("ukraine|kyiv|kiev|украин|киев", "UA"),
    ("russia|moscow|spb|petersburg|росси|москв|петербург", "RU"),
    ("kazakhstan|almaty|казахстан|алматы", "KZ"),
    ("moldova|chisinau|молдов|кишин", "MD"),
    ("romania|bucharest|румын|бухарест", "RO"),
    ("bulgaria|sofia|болгар|софи", "BG"),
    ("czech|prague|чехи|праг", "CZ"),
    ("hungary|budapest|венгр|будапешт", "HU"),
    ("latvia|riga|латви|риг", "LV"),
    ("lithuania|vilnius|литв|вильнюс", "LT"),
    ("estonia|tallinn", "EE"),
    ("belgium|brussels|бельги|брюссел", "BE"),
    ("bosnia|sarajevo|босни", "BA"),
    ("serbia|belgrade|серби|белград", "RS"),
    ("croatia|zagreb|хорват|загреб", "HR"),
    ("greece|athens|грец|афин", "GR"),
    ("portugal|lisbon|португал|лиссабон", "PT"),
    ("ireland|dublin|ирланд|дублин", "IE"),
    ("iceland|reykjavik|исланд", "IS"),
    ("canada", "CA"),
    ("malaysia|kuala lumpur|малайзи", "MY"),
    ("thailand|bangkok|тайланд|бангкок", "TH"),
    ("vietnam|ho chi minh|вьетнам", "VN"),
    ("indonesia|jakarta|индонез|джакарт", "ID"),
    ("philippines|manila|филиппин", "PH"),
    ("new zealand|auckland|новая зеланд", "NZ"),
    ("mexico|mexico city|мексик", "MX"),
    ("argentina|buenos aires|аргентин", "AR"),
    ("chile|santiago|чили|сантьяго", "CL"),
    ("colombia|bogota|колумб", "CO"),
    ("peru|lima|перу", "PE"),
    ("south africa|johannesburg|африк", "ZA"),
    ("egypt|cairo|египет|каир", "EG"),
    ("nigeria|lagos|нигери", "NG"),
    ("kenya|nairobi|кени", "KE"),
    ("morocco|casablanca|марокк", "MA"),
];

fn known_country_codes() -> &'static HashSet<&'static str> {
    static KNOWN: OnceLock<HashSet<&'static str>> = OnceLock::new();
    KNOWN.get_or_init(|| {
        let mut set: HashSet<&'static str> = HashSet::new();
        for (_, cc) in NAME_PATTERNS {
            set.insert(*cc);
        }
        for (cc, _) in COUNTRY_NAMES_RU {
            set.insert(*cc);
        }
        set
    })
}

/// Full Russian name table (code -> name), used both for lookup and the known-code set.
const COUNTRY_NAMES_RU: &[(&str, &str)] = &[
    ("US", "США"),
    ("DE", "Германия"),
    ("NL", "Нидерланды"),
    ("GB", "Великобритания"),
    ("FR", "Франция"),
    ("CA", "Канада"),
    ("JP", "Япония"),
    ("SG", "Сингапур"),
    ("IL", "Израиль"),
    ("EE", "Эстония"),
    ("LV", "Латвия"),
    ("LT", "Литва"),
    ("PL", "Польша"),
    ("FI", "Финляндия"),
    ("SE", "Швеция"),
    ("NO", "Норвегия"),
    ("DK", "Дания"),
    ("TR", "Турция"),
    ("AE", "ОАЭ"),
    ("IN", "Индия"),
    ("AU", "Австралия"),
    ("KR", "Южная Корея"),
    ("HK", "Гонконг"),
    ("BR", "Бразилия"),
    ("CH", "Швейцария"),
    ("AT", "Австрия"),
    ("ES", "Испания"),
    ("IT", "Италия"),
    ("UA", "Украина"),
    ("RU", "Россия"),
    ("KZ", "Казахстан"),
    ("MD", "Молдова"),
    ("RO", "Румыния"),
    ("BG", "Болгария"),
    ("CZ", "Чехия"),
    ("HU", "Венгрия"),
    ("BE", "Бельгия"),
    ("BA", "Босния"),
    ("RS", "Сербия"),
    ("HR", "Хорватия"),
    ("GR", "Греция"),
    ("PT", "Португалия"),
    ("IE", "Ирландия"),
    ("IS", "Исландия"),
    ("MY", "Малайзия"),
    ("TH", "Таиланд"),
    ("VN", "Вьетнам"),
    ("ID", "Индонезия"),
    ("PH", "Филиппины"),
    ("NZ", "Новая Зеландия"),
    ("MX", "Мексика"),
    ("AR", "Аргентина"),
    ("CL", "Чили"),
    ("CO", "Колумбия"),
    ("PE", "Перу"),
    ("ZA", "ЮАР"),
    ("EG", "Египет"),
    ("NG", "Нигерия"),
    ("KE", "Кения"),
    ("MA", "Марокко"),
    ("LU", "Люксембург"),
    ("CY", "Кипр"),
    ("MT", "Мальта"),
    ("SI", "Словения"),
    ("SK", "Словакия"),
    ("GE", "Грузия"),
    ("AM", "Армения"),
    ("AZ", "Азербайджан"),
    ("CN", "Китай"),
    ("TW", "Тайвань"),
    ("KH", "Камбоджа"),
];

/// Decodes a pair of regional-indicator symbols (a flag emoji) into an alpha-2 code.
fn flag_country_code(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() < 2 {
        return None;
    }
    for pair in chars.windows(2) {
        let a = pair[0] as u32;
        let b = pair[1] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let first = a - 0x1F1E6;
            let second = b - 0x1F1E6;
            if first <= 25 && second <= 25 {
                let c1 = char::from_u32('A' as u32 + first)?;
                let c2 = char::from_u32('A' as u32 + second)?;
                return Some(format!("{c1}{c2}"));
            }
        }
    }
    None
}

/// ASCII word-char test used by the `\b` emulation.
fn is_regex_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Matches one `|`-free branch. Supports plain substrings and a single `\btoken\b`.
fn branch_matches(haystack_lower: &str, branch: &str) -> bool {
    let branch = branch.trim();
    if branch.is_empty() {
        return false;
    }
    if let Some(token) = branch
        .strip_prefix("\\b")
        .and_then(|s| s.strip_suffix("\\b"))
    {
        let token = token.to_lowercase();
        if token.is_empty() {
            return false;
        }
        let mut search_from = 0usize;
        while let Some(rel) = haystack_lower[search_from..].find(&token) {
            let start = search_from + rel;
            let end = start + token.len();
            let before_ok = haystack_lower[..start]
                .chars()
                .next_back()
                .map(|c| !is_regex_word_char(c))
                .unwrap_or(true);
            let after_ok = haystack_lower[end..]
                .chars()
                .next()
                .map(|c| !is_regex_word_char(c))
                .unwrap_or(true);
            if before_ok && after_ok {
                return true;
            }
            search_from = start + token.len();
        }
        false
    } else {
        haystack_lower.contains(&branch.to_lowercase())
    }
}

/// Evaluates the Kotlin-style alternation pattern against already-lowercased text.
fn pattern_matches(haystack_lower: &str, pattern: &str) -> bool {
    pattern
        .split('|')
        .any(|branch| branch_matches(haystack_lower, branch))
}

/// Extracts an ISO-3166 alpha-2 code from flag emoji or free text; returns "" when unknown.
///
/// Accepts a slice of optional text fields (name, region, ...).
pub fn detect_country_code(texts: &[&str]) -> String {
    for text in texts {
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        if let Some(code) = flag_country_code(text) {
            return code;
        }
        let lower = text.to_lowercase();
        for (pattern, cc) in NAME_PATTERNS {
            if pattern_matches(&lower, pattern) {
                return (*cc).to_string();
            }
        }
        // Standalone uppercase 2-letter tokens against the known-code set.
        let chars: Vec<char> = text.chars().collect();
        let known = known_country_codes();
        let mut i = 0;
        while i + 1 < chars.len() {
            if chars[i].is_ascii_uppercase() && chars[i + 1].is_ascii_uppercase() {
                let before_ok = i == 0 || !chars[i - 1].is_ascii_alphabetic();
                let after_ok = i + 2 >= chars.len() || !chars[i + 2].is_ascii_alphabetic();
                if before_ok && after_ok {
                    let token: String = chars[i..i + 2].iter().collect();
                    if known.contains(token.as_str()) {
                        return token;
                    }
                }
            }
            i += 1;
        }
    }
    String::new()
}

/// Country of a node: explicit enriched `country_code` wins, then name/region detection.
pub fn country_of(node: &CustomServerNode) -> String {
    let explicit = node.country_code.trim().to_uppercase();
    if explicit.len() == 2 {
        return explicit;
    }
    detect_country_code(&[node.name.as_str(), node.region.as_str()])
}

/// IPv4 /24 (or full host for domains/IPv6) used for entry/exit diversity.
pub fn network_prefix(node: &CustomServerNode) -> String {
    let host = node
        .server
        .split(':')
        .next()
        .unwrap_or(node.server.as_str())
        .trim();
    let parts: Vec<&str> = host.split('.').collect();
    let valid_ipv4 = parts.len() == 4
        && parts
            .iter()
            .all(|p| p.parse::<u16>().map(|v| v <= 255).unwrap_or(false) && !p.is_empty());
    if valid_ipv4 {
        format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2])
    } else {
        host.to_lowercase()
    }
}

/// Protocols whose outbound can carry a TCP dial to the next hop, i.e. can act as
/// the entry of a detour chain. UDP-only transports are excluded.
pub fn is_chainable(protocol: &ServerProtocol) -> bool {
    matches!(
        protocol,
        ServerProtocol::VlessReality
            | ServerProtocol::VlessWs
            | ServerProtocol::Trojan
            | ServerProtocol::Shadowsocks
            | ServerProtocol::Socks5
            | ServerProtocol::HttpProxy
    )
}

#[derive(Clone)]
struct Ranked<'a> {
    node: &'a CustomServerNode,
    cc: String,
    prefix: String,
    score: i32,
}

fn latency_key(node: &CustomServerNode) -> i64 {
    if (1..=MAX_REASONABLE_LATENCY_MS).contains(&node.last_latency_ms) {
        node.last_latency_ms
    } else {
        i64::MAX
    }
}

fn verified_count(node: &CustomServerNode) -> u32 {
    u32::from(node.verified_hf)
        + u32::from(node.verified_claude)
        + u32::from(node.verified_telegram)
        + u32::from(node.verified_youtube)
}

fn estimate_chain_rtt(entry: &CustomServerNode, exit: &CustomServerNode) -> i64 {
    let a = (1..=MAX_REASONABLE_LATENCY_MS)
        .contains(&entry.last_latency_ms)
        .then_some(entry.last_latency_ms);
    let b = (1..=MAX_REASONABLE_LATENCY_MS)
        .contains(&exit.last_latency_ms)
        .then_some(exit.last_latency_ms);
    match (a, b) {
        (Some(a), Some(b)) => a + b,
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => -1,
    }
}

struct CountryBuild {
    cc: String,
    paths: Vec<MeshPath>,
    exit_count: usize,
    rank_score: i32,
    best_verified: u32,
    has_pinned: bool,
}

/// Runs the deterministic MeshVPN planner.
///
/// `available_geo` is the set of country codes with bundled rule-sets
/// (case-insensitive); pass [`bundled_geo_set`] for the production set.
pub fn plan(
    nodes: &[CustomServerNode],
    settings: &MeshSettings,
    available_geo: &HashSet<String>,
    now_ms: i64,
) -> MeshPlan {
    let cfg = settings.normalized();
    let mut warnings: Vec<String> = Vec::new();

    let candidates: Vec<&CustomServerNode> = nodes
        .iter()
        .filter(|n| !n.server.trim().is_empty() && (1..=65535).contains(&n.port))
        .collect();

    if candidates.is_empty() {
        warnings.push("mesh-no-servers".to_string());
        return MeshPlan {
            enabled: cfg.enabled,
            generated_at_ms: now_ms,
            total_candidates: nodes.len(),
            usable_nodes: 0,
            entry_tags: Vec::new(),
            paths: Vec::new(),
            country_groups: Vec::new(),
            global_group_tags: Vec::new(),
            geo_rule_set_tags: Vec::new(),
            warnings,
        };
    }

    let ranked: Vec<Ranked<'_>> = candidates
        .iter()
        .map(|node| {
            let node: &CustomServerNode = node;
            Ranked {
                cc: country_of(node),
                prefix: network_prefix(node),
                score: score_node(node, node.last_latency_ms) as i32,
                node,
            }
        })
        .collect();

    // ---- Entries: fastest chainable tunnels, one per network prefix ----
    let mut entry_pool: Vec<&Ranked<'_>> = ranked
        .iter()
        .filter(|r| is_chainable(&r.node.protocol))
        .collect();
    entry_pool.sort_by(|a, b| {
        latency_key(a.node)
            .cmp(&latency_key(b.node))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| a.node.id.cmp(&b.node.id))
    });
    let mut entry_prefixes: HashSet<String> = HashSet::new();
    let mut entries: Vec<&Ranked<'_>> = Vec::new();
    for ranked_entry in entry_pool {
        if entry_prefixes.insert(ranked_entry.prefix.clone()) {
            entries.push(ranked_entry);
            if entries.len() >= cfg.max_entries as usize {
                break;
            }
        }
    }
    let entry_tags: Vec<String> = entries.iter().map(|e| e.node.outbound_tag()).collect();
    if cfg.multi_hop && entries.is_empty() {
        warnings.push("mesh-no-chain-entries".to_string());
    }

    // ---- Country exits (preserve first-seen country order for chain indexing) ----
    let geo_lower: HashSet<String> = available_geo.iter().map(|c| c.to_lowercase()).collect();
    let mut country_order: Vec<String> = Vec::new();
    let mut by_country: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, item) in ranked.iter().enumerate() {
        if item.cc.len() == 2 {
            let cc = item.cc.to_uppercase();
            if !by_country.contains_key(&cc) {
                country_order.push(cc.clone());
            }
            by_country.entry(cc).or_default().push(index);
        }
    }

    let mut country_builds: Vec<CountryBuild> = Vec::new();
    let mut all_paths: Vec<MeshPath> = Vec::new();
    let mut chain_index: usize = 0;

    for cc in country_order {
        if !geo_lower.contains(&cc.to_lowercase()) {
            continue;
        }
        let indices = match by_country.get(&cc) {
            Some(v) => v,
            None => continue,
        };
        let mut exits_sorted: Vec<&Ranked<'_>> = indices.iter().map(|i| &ranked[*i]).collect();
        exits_sorted.sort_by(|a, b| {
            b.node
                .pinned
                .cmp(&a.node.pinned)
                .then_with(|| verified_count(b.node).cmp(&verified_count(a.node)))
                .then_with(|| b.score.cmp(&a.score))
                .then_with(|| latency_key(a.node).cmp(&latency_key(b.node)))
                .then_with(|| a.node.id.cmp(&b.node.id))
        });

        let direct_slots = if cfg.multi_hop {
            1usize
        } else {
            cfg.max_paths_per_country as usize
        };
        let chain_slots = if cfg.multi_hop {
            (cfg.max_paths_per_country as usize).saturating_sub(direct_slots)
        } else {
            0
        };

        let mut paths: Vec<MeshPath> = Vec::new();
        let mut used_exit_tags: HashSet<String> = HashSet::new();

        // Always keep at least one direct path per country (chaining may be blocked).
        for exit in exits_sorted.iter().take(direct_slots) {
            let tag = exit.node.outbound_tag();
            if used_exit_tags.insert(tag.clone()) {
                paths.push(MeshPath {
                    outbound_tag: tag.clone(),
                    kind: MeshPath::KIND_DIRECT.to_string(),
                    exit_tag: tag,
                    entry_tag: None,
                    country_code: cc.clone(),
                    score: exit.score,
                    estimated_rtt_ms: if exit.node.last_latency_ms > 0 {
                        exit.node.last_latency_ms
                    } else {
                        -1
                    },
                });
            }
        }

        // Chained paths: best chainable exits via diverse fast entries.
        if chain_slots > 0 {
            let chainable_exits: Vec<&Ranked<'_>> = exits_sorted
                .iter()
                .copied()
                .filter(|r| {
                    is_chainable(&r.node.protocol)
                        && !used_exit_tags.contains(&r.node.outbound_tag())
                })
                .collect();
            let mut used_entries: HashSet<String> = HashSet::new();
            for exit in chainable_exits {
                if paths.len() >= cfg.max_paths_per_country as usize {
                    break;
                }
                let chosen = entries.iter().find(|entry| {
                    let entry_tag = entry.node.outbound_tag();
                    !used_entries.contains(&entry_tag)
                        && entry_tag != exit.node.outbound_tag()
                        && entry.prefix != exit.prefix
                        && entry.node.server != exit.node.server
                });
                let Some(entry) = chosen else { continue };
                let entry_tag = entry.node.outbound_tag();
                let exit_tag = exit.node.outbound_tag();
                used_entries.insert(entry_tag.clone());
                used_exit_tags.insert(exit_tag.clone());
                let chain_tag = format!("{CHAIN_TAG_PREFIX}{chain_index}");
                chain_index += 1;
                let rtt = estimate_chain_rtt(entry.node, exit.node);
                let score = (f64::from(exit.score) * 0.6 + f64::from(entry.score) * 0.4) as i32;
                paths.push(MeshPath {
                    outbound_tag: chain_tag,
                    kind: MeshPath::KIND_CHAIN.to_string(),
                    exit_tag,
                    entry_tag: Some(entry_tag),
                    country_code: cc.clone(),
                    score,
                    estimated_rtt_ms: rtt,
                });
            }
        }

        if !paths.is_empty() {
            all_paths.extend(paths.clone());
            let rank_score = exits_sorted.iter().map(|r| r.score).max().unwrap_or(0);
            let best_verified = exits_sorted
                .iter()
                .map(|r| verified_count(r.node))
                .max()
                .unwrap_or(0);
            let has_pinned = exits_sorted.iter().any(|r| r.node.pinned);
            country_builds.push(CountryBuild {
                cc,
                paths,
                exit_count: exits_sorted.len(),
                rank_score,
                best_verified,
                has_pinned,
            });
        }
    }

    // ---- Select the strongest country groups, capped ----
    // Groups with pinned/freshly verified exits come first so the mesh urltest starts on a
    // node that was actually reachable during discovery instead of a stale dead group.
    let mut selected: Vec<&CountryBuild> = country_builds.iter().collect();
    selected.sort_by(|a, b| {
        b.has_pinned
            .cmp(&a.has_pinned)
            .then_with(|| b.best_verified.cmp(&a.best_verified))
            .then_with(|| b.exit_count.cmp(&a.exit_count))
            .then_with(|| b.rank_score.cmp(&a.rank_score))
            .then_with(|| a.cc.cmp(&b.cc))
    });
    selected.truncate(cfg.max_country_groups as usize);

    let groups: Vec<MeshCountryGroup> = selected
        .iter()
        .map(|b| MeshCountryGroup {
            country_code: b.cc.clone(),
            country_name: country_name_ru(&b.cc),
            group_tag: country_group_tag(&b.cc),
            rule_set_tag: geo_rule_set_tag(&b.cc),
            path_tags: b.paths.iter().map(|p| p.outbound_tag.clone()).collect(),
            exit_count: b.exit_count,
        })
        .collect();

    // ---- Global fallback paths: best direct nodes outside group paths ----
    let group_path_tags: HashSet<String> = groups
        .iter()
        .flat_map(|g| g.path_tags.iter().cloned())
        .collect();

    let mut global_pool: Vec<&Ranked<'_>> = ranked
        .iter()
        .filter(|r| !group_path_tags.contains(&r.node.outbound_tag()))
        .collect();
    // Stable sort: ties keep the original (profile) order, like Kotlin sortedWith.
    global_pool.sort_by(|a, b| {
        b.node
            .pinned
            .cmp(&a.node.pinned)
            .then_with(|| verified_count(b.node).cmp(&verified_count(a.node)))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| latency_key(a.node).cmp(&latency_key(b.node)))
    });
    // Every pinned/verified node must be reachable through mesh-auto-out even when the soft
    // max_global_paths cap is small; the hard ceiling keeps the outbound count bounded.
    let trusted_global = global_pool
        .iter()
        .filter(|r| r.node.pinned || verified_count(r.node) > 0)
        .count();
    let global_limit = (cfg.max_global_paths as usize)
        .max(trusted_global)
        .clamp(1, 24);
    let mut global_prefixes: HashSet<String> = HashSet::new();
    let mut global_direct: Vec<MeshPath> = Vec::new();
    for item in global_pool {
        let trusted = item.node.pinned || verified_count(item.node) > 0;
        if !trusted && !global_prefixes.insert(item.prefix.clone()) {
            continue;
        }
        global_prefixes.insert(item.prefix.clone());
        let tag = item.node.outbound_tag();
        global_direct.push(MeshPath {
            outbound_tag: tag.clone(),
            kind: MeshPath::KIND_DIRECT.to_string(),
            exit_tag: tag,
            entry_tag: None,
            country_code: item.cc.clone(),
            score: item.score,
            estimated_rtt_ms: if item.node.last_latency_ms > 0 {
                item.node.last_latency_ms
            } else {
                -1
            },
        });
        if global_direct.len() >= global_limit {
            break;
        }
    }
    all_paths.extend(global_direct.clone());

    let mut global_members: Vec<String> = groups.iter().map(|g| g.group_tag.clone()).collect();
    for path in &global_direct {
        if !global_members.contains(&path.outbound_tag) {
            global_members.push(path.outbound_tag.clone());
        }
    }

    if groups.is_empty() {
        warnings.push("mesh-no-geo-groups".to_string());
    }
    if global_members.is_empty() {
        warnings.push("mesh-empty".to_string());
    }

    // Distinct paths by outbound tag, preserving first occurrence order.
    let mut seen_path_tags: HashSet<String> = HashSet::new();
    let paths: Vec<MeshPath> = all_paths
        .into_iter()
        .filter(|p| seen_path_tags.insert(p.outbound_tag.clone()))
        .collect();

    let mut geo_tags: Vec<String> = groups.iter().map(|g| g.rule_set_tag.clone()).collect();
    geo_tags.sort();
    geo_tags.dedup();

    // Kotlin `warnings.distinct()` keeps the first occurrence order.
    let mut warning_seen: HashSet<String> = HashSet::new();
    let warnings: Vec<String> = warnings
        .into_iter()
        .filter(|w| warning_seen.insert(w.clone()))
        .collect();

    MeshPlan {
        enabled: cfg.enabled,
        generated_at_ms: now_ms,
        total_candidates: nodes.len(),
        usable_nodes: candidates.len(),
        entry_tags,
        paths,
        country_groups: groups,
        global_group_tags: global_members,
        geo_rule_set_tags: geo_tags,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::servers::ServerProtocol;

    /// Minimal valid node for planner tests. The planner itself does not validate
    /// credentials; fields irrelevant to planning use neutral values.
    fn node(
        id: &str,
        name: &str,
        protocol: ServerProtocol,
        server: &str,
        latency: i64,
        score: u8,
        country: &str,
        verified_claude: bool,
    ) -> CustomServerNode {
        CustomServerNode {
            id: id.to_string(),
            name: name.to_string(),
            protocol,
            server: server.to_string(),
            port: 443,
            enabled: true,
            region: String::new(),
            country_code: country.to_string(),
            uuid_or_password: "test-credential".to_string(),
            sni: "example.com".to_string(),
            flow: String::new(),
            public_key: String::new(),
            short_id: String::new(),
            fingerprint: "chrome".to_string(),
            ws_path: String::new(),
            ws_host: String::new(),
            obfs_type: String::new(),
            obfs_password: String::new(),
            grpc_service_name: String::new(),
            http_upgrade: false,
            congestion_control: String::new(),
            ss_method: String::new(),
            wg_private_key: String::new(),
            wg_peer_public_key: String::new(),
            wg_address_v4: String::new(),
            wg_address_v6: String::new(),
            wg_reserved: Vec::new(),
            jc: None,
            jmin: None,
            jmax: None,
            quality_score: score,
            verified_hf: false,
            verified_claude,
            verified_telegram: false,
            verified_youtube: false,
            last_latency_ms: latency,
            source_feed: String::new(),
            pinned: false,
            last_verified_ms: 0,
        }
    }

    fn reality(
        id: &str,
        name: &str,
        server: &str,
        latency: i64,
        verified: bool,
    ) -> CustomServerNode {
        node(
            id,
            name,
            ServerProtocol::VlessReality,
            server,
            latency,
            70,
            "",
            verified,
        )
    }

    #[test]
    fn empty_pool_yields_empty_plan_with_warning() {
        let plan = plan(
            &[],
            &MeshSettings {
                enabled: true,
                ..Default::default()
            },
            &bundled_geo_set(),
            1,
        );
        assert!(plan.is_empty());
        assert!(plan.warnings.contains(&"mesh-no-servers".to_string()));
        assert_eq!(MESH_AUTO_TAG, "mesh-auto-out");
    }

    #[test]
    fn groups_direct_and_chained_paths_with_diverse_entry_exit() {
        let nodes = vec![
            reality("de1", "🇩🇪 Germany Frankfurt", "5.6.7.8", 120, true),
            reality("de2", "Germany Berlin", "5.6.9.10", 260, false),
            reality("lv1", "🇱🇻 Latvia Riga", "31.58.46.233", 300, true),
            node(
                "us1",
                "United States New York",
                ServerProtocol::Hysteria2,
                "203.0.113.9",
                400,
                70,
                "",
                false,
            ),
            reality("ee1", "Estonia Tallinn", "192.0.2.20", 180, false),
        ];
        let settings = MeshSettings {
            enabled: true,
            max_paths_per_country: 3,
            max_entries: 4,
            ..Default::default()
        };
        let plan = plan(&nodes, &settings, &bundled_geo_set(), 42);

        assert_eq!(plan.usable_nodes, 5);
        let by_cc: HashMap<&str, &MeshCountryGroup> = plan
            .country_groups
            .iter()
            .map(|g| (g.country_code.as_str(), g))
            .collect();
        assert!(
            by_cc.contains_key("DE"),
            "DE group missing: {:?}",
            plan.country_groups
        );
        assert!(by_cc.contains_key("LV"));
        assert!(by_cc.contains_key("US"));
        assert!(by_cc.contains_key("EE"));

        let de = by_cc.get("DE").unwrap();
        assert_eq!(de.group_tag, country_group_tag("DE"));
        assert_eq!(de.rule_set_tag, geo_rule_set_tag("DE"));
        assert!(!de.path_tags.is_empty());

        let chains: Vec<&MeshPath> = plan.paths.iter().filter(|p| p.is_chain()).collect();
        assert!(
            !chains.is_empty(),
            "expected at least one chain with 5 diverse nodes"
        );
        for path in chains {
            let entry = path.entry_tag.as_ref().expect("chain entry tag");
            assert_ne!(entry, &path.exit_tag);
            assert!(path.outbound_tag.starts_with(CHAIN_TAG_PREFIX));
        }

        assert!(plan.global_group_tags.contains(&country_group_tag("DE")));
        assert!(plan.geo_rule_set_tags.contains(&geo_rule_set_tag("DE")));
        assert!(!plan.is_empty());
    }

    #[test]
    fn multi_hop_disabled_produces_direct_paths_only() {
        let nodes = vec![
            reality("de1", "Germany", "5.6.7.8", 200, false),
            reality("de2", "Germany", "5.6.9.10", 200, false),
            reality("lv1", "Latvia", "31.58.46.233", 200, false),
        ];
        let settings = MeshSettings {
            enabled: true,
            multi_hop: false,
            ..Default::default()
        };
        let plan = plan(&nodes, &settings, &bundled_geo_set(), 1);
        assert!(plan.paths.iter().all(|p| p.kind == MeshPath::KIND_DIRECT));
        assert!(!plan.paths.iter().any(|p| p.is_chain()));
    }

    #[test]
    fn entry_candidates_are_chainable_and_prefix_diverse() {
        let nodes = vec![
            reality("r1", "DE Reality", "1.2.3.4", 50, false),
            reality("r2", "DE Reality same prefix", "1.2.3.99", 60, false),
            node(
                "h1",
                "US Hysteria",
                ServerProtocol::Hysteria2,
                "9.9.9.9",
                40,
                70,
                "",
                false,
            ),
            node(
                "w1",
                "JP WireGuard",
                ServerProtocol::Wireguard,
                "8.8.8.8",
                30,
                70,
                "",
                false,
            ),
            node(
                "t1",
                "NL Trojan",
                ServerProtocol::Trojan,
                "7.7.7.7",
                90,
                70,
                "",
                false,
            ),
        ];
        let plan = plan(
            &nodes,
            &MeshSettings {
                enabled: true,
                ..Default::default()
            },
            &bundled_geo_set(),
            1,
        );
        let tag_of = |id: &str| format!("custom-{id}");
        let entry_tags = &plan.entry_tags;
        assert!(!entry_tags.contains(&tag_of("h1")));
        assert!(!entry_tags.contains(&tag_of("w1")));
        // The two same-/24 Reality nodes collapse to one entry.
        let reality_entries = entry_tags
            .iter()
            .filter(|t| t.contains("r1") || t.contains("r2"))
            .count();
        assert_eq!(reality_entries, 1);
    }

    #[test]
    fn country_detection_reads_flags_names_and_bare_codes() {
        assert_eq!(detect_country_code(&["🇩🇪 Germany Frankfurt"]), "DE");
        assert_eq!(detect_country_code(&["0025 | 🇱🇻 Latvia | Riga"]), "LV");
        assert_eq!(detect_country_code(&["Tokyo Node"]), "JP");
        assert_eq!(detect_country_code(&["Anonymous Relay"]), "");
        assert_eq!(country_name_ru("de"), "Германия");
        // Bare standalone code fallback.
        assert_eq!(detect_country_code(&["Fast DE node"]), "DE");
        // Embedded uppercase run inside a word must not match.
        assert_eq!(detect_country_code(&["ABCDEFG"]), "");
    }

    #[test]
    fn caps_limit_number_of_country_groups() {
        let mut nodes = Vec::new();
        let codes = [
            "de", "lv", "ee", "pl", "fi", "se", "no", "dk", "nl", "fr", "gb", "jp",
        ];
        for (i, cc) in codes.iter().enumerate() {
            nodes.push(reality(
                &format!("n{i}"),
                &cc.to_uppercase(),
                &format!("10.20.{i}.1"),
                100 + i as i64,
                false,
            ));
        }
        let settings = MeshSettings {
            enabled: true,
            max_country_groups: 3,
            max_paths_per_country: 1,
            ..Default::default()
        };
        let plan = plan(&nodes, &settings, &bundled_geo_set(), 1);
        assert_eq!(plan.country_groups.len(), 3);
    }

    #[test]
    fn network_prefix_collapses_ipv4_24_and_keeps_hosts() {
        let ip = reality("a", "A", "5.6.7.8", 10, false);
        assert_eq!(network_prefix(&ip), "5.6.7.0/24");
        let host = reality("b", "B", "node.example.com", 10, false);
        assert_eq!(network_prefix(&host), "node.example.com");
    }

    #[test]
    fn settings_normalize_clamps_caps() {
        let s = MeshSettings {
            max_country_groups: 0,
            max_paths_per_country: 99,
            max_entries: 0,
            max_global_paths: 999,
            ..Default::default()
        }
        .normalized();
        assert_eq!(s.max_country_groups, 1);
        assert_eq!(s.max_paths_per_country, 6);
        assert_eq!(s.max_entries, 1);
        assert_eq!(s.max_global_paths, 24);
    }

    #[test]
    fn chainable_protocol_set_matches_contract() {
        assert!(is_chainable(&ServerProtocol::VlessReality));
        assert!(is_chainable(&ServerProtocol::VlessWs));
        assert!(is_chainable(&ServerProtocol::Trojan));
        assert!(is_chainable(&ServerProtocol::Shadowsocks));
        assert!(is_chainable(&ServerProtocol::Socks5));
        assert!(is_chainable(&ServerProtocol::HttpProxy));
        assert!(!is_chainable(&ServerProtocol::Hysteria2));
        assert!(!is_chainable(&ServerProtocol::Tuic));
        assert!(!is_chainable(&ServerProtocol::Wireguard));
        assert!(!is_chainable(&ServerProtocol::Ssh));
    }
}
