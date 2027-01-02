import { translateUi } from "./i18n";
import {
  defaultMeshSettings,
  type CustomServerNode,
  type MeshPath,
  type MeshPlan,
  type MeshSettings,
  type ProfileForm,
} from "./types";

export const protocolBadge = (proto: CustomServerNode["protocol"]) => {
  switch (proto) {
    case "vless_reality": return "REALITY";
    case "vless_ws": return "WS+TLS";
    case "hysteria2": return "HY2";
    case "tuic": return "TUIC";
    case "trojan": return "TROJAN";
    case "shadowsocks": return "SS";
    case "wireguard": return "WG";
    case "socks5": return "SOCKS5";
    case "http_proxy": return "HTTP";
    case "ssh": return "SSH";
    case "anytls": return "ANYTLS";
  }
};

export const regionFlag = (region?: string): string => {
  const code = (region ?? "").trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return "🌐";
  return String.fromCodePoint(127397 + code.charCodeAt(0), 127397 + code.charCodeAt(1));
};

export const buildShareUri = (node: CustomServerNode): string => {
  const name = encodeURIComponent(node.name);
  switch (node.protocol) {
    case "vless_reality": {
      const q = new URLSearchParams({
        security: "reality",
        sni: node.sni || "",
        pbk: node.public_key || "",
        fp: node.fingerprint || "chrome",
      });
      if (node.short_id) q.set("sid", node.short_id);
      if (node.grpc_service_name) {
        q.set("type", "grpc");
        q.set("serviceName", node.grpc_service_name);
      } else {
        q.set("type", "tcp");
        if (node.flow) q.set("flow", node.flow);
      }
      return `vless://${encodeURIComponent(node.uuid_or_password || "")}@${node.server}:${node.port}?${q.toString()}#${name}`;
    }
    case "hysteria2": {
      const q = new URLSearchParams({ sni: node.sni || node.server });
      if (node.obfs_type && node.obfs_password) {
        q.set("obfs", node.obfs_type);
        q.set("obfs-password", node.obfs_password);
      }
      return `hy2://${encodeURIComponent(node.uuid_or_password || "")}@${node.server}:${node.port}?${q.toString()}#${name}`;
    }
    case "tuic":
      return `tuic://${node.uuid_or_password || ""}@${node.server}:${node.port}?sni=${encodeURIComponent(node.sni || node.server)}&congestion_control=${node.congestion_control || "bbr"}#${name}`;
    case "trojan":
      return `trojan://${encodeURIComponent(node.uuid_or_password || "")}@${node.server}:${node.port}?sni=${encodeURIComponent(node.sni || node.server)}#${name}`;
    case "vless_ws": {
      const q = new URLSearchParams({
        security: "tls",
        sni: node.sni || node.ws_host || node.server,
        type: node.http_upgrade ? "httpupgrade" : "ws",
        path: node.ws_path || "/",
        host: node.ws_host || node.sni || node.server,
        fp: node.fingerprint || "chrome",
      });
      return `vless://${encodeURIComponent(node.uuid_or_password || "")}@${node.server}:${node.port}?${q.toString()}#${name}`;
    }
    case "socks5": {
      const auth = node.uuid_or_password ? `${node.uuid_or_password}@` : "";
      return `socks5://${auth}${node.server}:${node.port}#${name}`;
    }
    case "http_proxy": {
      const scheme = node.sni ? "https-proxy" : "http-proxy";
      const auth = node.uuid_or_password ? `${node.uuid_or_password}@` : "";
      return `${scheme}://${auth}${node.server}:${node.port}#${name}`;
    }
    case "ssh":
      return `ssh://${node.uuid_or_password || ""}@${node.server}:${node.port}#${name}`;
    case "anytls":
      return `anytls://${encodeURIComponent(node.uuid_or_password || "")}@${node.server}:${node.port}?sni=${encodeURIComponent(node.sni || node.server)}&fp=${encodeURIComponent(node.fingerprint || "chrome")}#${name}`;
    default:
      return `${node.server}:${node.port}`;
  }
};

export const formatRate = (bps: number) =>
  translateUi(
    bps < 1024
      ? `${Math.round(bps)} Б/с`
      : bps < 1024 * 1024
        ? `${(bps / 1024).toFixed(1)} КБ/с`
        : `${(bps / (1024 * 1024)).toFixed(2)} МБ/с`,
  );

export const formatBytes = (bytes: number) =>
  translateUi(
    bytes < 1024
      ? `${bytes} Б`
      : bytes < 1024 * 1024
        ? `${(bytes / 1024).toFixed(1)} КБ`
        : bytes < 1024 * 1024 * 1024
          ? `${(bytes / (1024 * 1024)).toFixed(1)} МБ`
          : `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} ГБ`,
  );

export const tierForScore = (score: number) => (score >= 80 ? "S" : score >= 62 ? "A" : score >= 45 ? "B" : "C");

export const tierStyle = (tier: string) => {
  switch (tier) {
    case "S": return "bg-rs-green/20 text-rs-green";
    case "A": return "bg-rs-accent/20 text-rs-accent";
    case "B": return "bg-rs-yellow/20 text-rs-yellow";
    default: return "bg-slate-500/20 text-rs-muted";
  }
};

export const customTag = (id: string) =>
  `custom-${id.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "node"}`;

export const toCsv = (value: unknown): string => {
  if (Array.isArray(value)) return value.map((item) => String(item).trim()).filter(Boolean).join(", ");
  if (typeof value === "string") return value;
  return "";
};

export const formatTimer = (secs: number) => {
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
};

export const parseProfileJson = (raw: string, prev: ProfileForm): ProfileForm => {
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  return {
    ...prev,
    clash_secret: String(parsed.clash_secret ?? prev.clash_secret),
    warp_private_key: String(parsed.warp_private_key ?? prev.warp_private_key),
    warp_ipv6: String(parsed.warp_ipv6 ?? prev.warp_ipv6),
    warp_server: String(parsed.warp_server ?? prev.warp_server),
    warp_port: Number(parsed.warp_port ?? prev.warp_port),
    reserved: (Array.isArray(parsed.reserved) && parsed.reserved.length === 3
      ? parsed.reserved.map((n) => Number(n))
      : prev.reserved) as [number, number, number],
    jc: Number(parsed.jc ?? prev.jc),
    jmin: Number(parsed.jmin ?? prev.jmin),
    jmax: Number(parsed.jmax ?? prev.jmax),
    worker_server: String(parsed.worker_server ?? prev.worker_server),
    worker_uuid: String(parsed.worker_uuid ?? prev.worker_uuid),
    worker_domain: String(parsed.worker_domain ?? prev.worker_domain),
    proxy_ip: String(parsed.proxy_ip ?? prev.proxy_ip),
    smart_dns_host: String(parsed.smart_dns_host ?? prev.smart_dns_host),
    fallback_dns_host: String(parsed.fallback_dns_host ?? prev.fallback_dns_host),
    tls_fragment_enabled: Boolean(parsed.tls_fragment_enabled ?? prev.tls_fragment_enabled),
    watchdog_enabled: Boolean(parsed.watchdog_enabled ?? prev.watchdog_enabled),
    auto_refresh_hours: Number(parsed.auto_refresh_hours ?? prev.auto_refresh_hours),
    geoip_ru_direct: Boolean(parsed.geoip_ru_direct ?? prev.geoip_ru_direct),
    active_scenario: String(parsed.active_scenario ?? prev.active_scenario),
    auto_connect_untrusted_wifi: Boolean(parsed.auto_connect_untrusted_wifi ?? prev.auto_connect_untrusted_wifi),
    trusted_wifi_ssids: toCsv(parsed.trusted_wifi_ssids),
    kill_switch_enabled: Boolean(parsed.kill_switch_enabled ?? prev.kill_switch_enabled),
    global_hotkey: String(parsed.global_hotkey ?? prev.global_hotkey),
    hotspot_user: String(parsed.hotspot_user ?? prev.hotspot_user),
    hotspot_password: String(parsed.hotspot_password ?? prev.hotspot_password),
    youtube_channel: String(parsed.youtube_channel ?? prev.youtube_channel),
    telegram_channel: String(parsed.telegram_channel ?? prev.telegram_channel),
    claude_channel: String(parsed.claude_channel ?? prev.claude_channel),
    ai_general_channel: String(parsed.ai_general_channel ?? prev.ai_general_channel),
    huggingface_channel: String(parsed.huggingface_channel ?? prev.huggingface_channel),
    process_proxy: toCsv(parsed.process_proxy),
    process_direct: toCsv(parsed.process_direct),
    full_tunnel_mode: Boolean(parsed.full_tunnel_mode ?? prev.full_tunnel_mode),
    dns_only_mode: Boolean(parsed.dns_only_mode ?? prev.dns_only_mode),
    data_saver_enabled: Boolean(parsed.data_saver_enabled ?? prev.data_saver_enabled),
    ai_guard_openai: Boolean(parsed.ai_guard_openai ?? prev.ai_guard_openai),
    ai_guard_gemini: Boolean(parsed.ai_guard_gemini ?? prev.ai_guard_gemini),
    custom_proxy_domains: toCsv(parsed.custom_proxy_domains),
    custom_direct_domains: toCsv(parsed.custom_direct_domains),
    extra_worker_relays: Array.isArray(parsed.extra_worker_relays) ? (parsed.extra_worker_relays as string[]) : [],
    backup_proxy_ips: Array.isArray(parsed.backup_proxy_ips) ? (parsed.backup_proxy_ips as string[]) : [],
    custom_servers: Array.isArray(parsed.custom_servers) ? (parsed.custom_servers as CustomServerNode[]) : [],
    subscription_urls: Array.isArray(parsed.subscription_urls) ? (parsed.subscription_urls as string[]) : [],
    preferred_server_tag: String(parsed.preferred_server_tag ?? ""),
    transit_mode: Boolean(parsed.transit_mode ?? prev.transit_mode),
    cloudflare_free_mode: Boolean(parsed.cloudflare_free_mode ?? prev.cloudflare_free_mode),
    warp_masque_enabled: Boolean(parsed.warp_masque_enabled ?? prev.warp_masque_enabled),
    bypass_ai_extended: Boolean(parsed.bypass_ai_extended ?? prev.bypass_ai_extended),
    bypass_dev_cloud: Boolean(parsed.bypass_dev_cloud ?? prev.bypass_dev_cloud),
    bypass_productivity: Boolean(parsed.bypass_productivity ?? prev.bypass_productivity),
    bypass_social_comm: Boolean(parsed.bypass_social_comm ?? prev.bypass_social_comm),
    bypass_media_travel: Boolean(parsed.bypass_media_travel ?? prev.bypass_media_travel),
    bypass_google_auth: Boolean(parsed.bypass_google_auth ?? prev.bypass_google_auth),
    transport_override: (parsed.transport_override === "wifi" || parsed.transport_override === "mobile"
      ? parsed.transport_override
      : "auto"),
    wifi_profile: parsed.wifi_profile && typeof parsed.wifi_profile === "object"
      ? { ...prev.wifi_profile, ...(parsed.wifi_profile as Partial<ProfileForm["wifi_profile"]>) }
      : prev.wifi_profile,
    mobile_profile: parsed.mobile_profile && typeof parsed.mobile_profile === "object"
      ? { ...prev.mobile_profile, ...(parsed.mobile_profile as Partial<ProfileForm["mobile_profile"]>) }
      : prev.mobile_profile,
    mesh: normalizeMesh(parsed.mesh),
  };
};

/** Merges a persisted/remote `mesh` object over safe defaults, coercing caps. */
export const normalizeMesh = (raw: unknown): MeshSettings => {
  const base = defaultMeshSettings();
  if (!raw || typeof raw !== "object") return base;
  const m = raw as Record<string, unknown>;
  const bool = (v: unknown, fallback: boolean) => (typeof v === "boolean" ? v : fallback);
  const num = (v: unknown, fallback: number, min: number, max: number) => {
    const n = typeof v === "number" && Number.isFinite(v) ? Math.trunc(v) : fallback;
    return Math.min(max, Math.max(min, n));
  };
  return {
    enabled: bool(m.enabled, base.enabled),
    smart_exit: bool(m.smart_exit, base.smart_exit),
    multi_hop: bool(m.multi_hop, base.multi_hop),
    max_country_groups: num(m.max_country_groups, base.max_country_groups, 1, 40),
    max_paths_per_country: num(m.max_paths_per_country, base.max_paths_per_country, 1, 6),
    max_entries: num(m.max_entries, base.max_entries, 1, 10),
    max_global_paths: num(m.max_global_paths, base.max_global_paths, 1, 24),
    prefer_verified: bool(m.prefer_verified, base.prefer_verified),
    auto_refresh: bool(m.auto_refresh, base.auto_refresh),
  };
};

export const buildProfilePayload = (p: ProfileForm) => ({
  ...p,
  process_proxy: p.process_proxy.split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
  process_direct: p.process_direct.split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
  custom_proxy_domains: p.custom_proxy_domains.split(/[,\n]/).map((s) => s.trim().toLowerCase()).filter(Boolean),
  custom_direct_domains: p.custom_direct_domains.split(/[,\n]/).map((s) => s.trim().toLowerCase()).filter(Boolean),
  trusted_wifi_ssids: p.trusted_wifi_ssids.split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
});

/**
 * Resolves a Clash path/outbound tag to a human-readable active route for the
 * MeshVPN vs VPN indicator. Chain paths are mapped through the planner's MeshPlan.
 */
export const describeMeshPath = (
  tag: string | null | undefined,
  profile: Pick<ProfileForm, "custom_servers">,
  plan: MeshPlan | null | undefined,
): { label: string; kind: "chain" | "direct"; path: MeshPath | null; countryCode: string } | null => {
  if (!tag) return null;
  const nodeName = (t?: string | null) => {
    if (!t) return "";
    const node = profile.custom_servers.find((n) => customTag(n.id) === t);
    return node?.name || t;
  };
  const path: MeshPath | null = plan?.paths.find((p) => p.outbound_tag === tag) ?? null;
  if (path) {
    const exitName = nodeName(path.exit_tag);
    if (path.kind === "chain") {
      return {
        label: `${nodeName(path.entry_tag)} → ${exitName}`,
        kind: "chain",
        path,
        countryCode: path.country_code,
      };
    }
    return { label: exitName, kind: "direct", path, countryCode: path.country_code };
  }
  if (tag.startsWith("mesh-chain-")) {
    return { label: `цепочка ${tag.replace("mesh-chain-", "#")}`, kind: "chain", path: null, countryCode: "" };
  }
  return { label: nodeName(tag), kind: "direct", path: null, countryCode: "" };
};

export const SCENARIOS: { id: "train" | "ai_pro" | "hotel" | "home"; icon: string; title: string; hint: string }[] = [
  { id: "train", icon: "🚆", title: "Поезд", hint: "30с, TLS Frag, Data Saver" },
  { id: "ai_pro", icon: "🤖", title: "AI Pro", hint: "Comss DNS, AI Guard" },
  { id: "hotel", icon: "🏨", title: "Отель", hint: "Весь трафик, TLS Frag" },
  { id: "home", icon: "🏠", title: "Дом", hint: "Умный, 60с, GeoIP RU" },
];
