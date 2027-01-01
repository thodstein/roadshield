export type TunnelStatus = {
  running: boolean;
  active_channel: string;
  core_path: string | null;
  config_path: string | null;
  service_pipe: string;
  uptime_seconds: number;
  mixed_port?: number;
  clash_port?: number;
};

export type HealthItem = { service: string; status: string; latency_ms: number; detail: string };
export type ClaudeSafety = { safe: boolean; indicator: string; warning: string | null };
export type MasqueStatus = {
  enabled: boolean;
  registered: boolean;
  running: boolean;
  port: number;
  last_error: string | null;
};
export type AuditResult = {
  direct_ip: string | null;
  exit_ip: { ip: string; country: string | null; org: string | null } | null;
  dns_resolver: string | null;
  exit_ipv6?: string | null;
  leak_status?: string;
  leak_detail?: string;
  error: string | null;
};

export type WatchdogStatus = {
  enabled: boolean;
  last_check_ms: number;
  last_ok_ms: number;
  consecutive_failures: number;
  auto_switches: number;
  last_event: string;
  events: string[];
};

export type DesktopUpdateManifest = {
  version: string;
  setupUrl: string;
  sha256: string;
  sizeBytes: number;
  notes: string;
  publishedAt: string;
};

export type DesktopUpdateInfo = {
  available: boolean;
  current_version: string;
  manifest?: DesktopUpdateManifest;
};

export type Sniffed = { host: string; route: "Direct" | "Proxy" | "Blocked"; last_seen_ms: number };

export type LiveConnection = {
  id: string;
  host: string;
  network: string;
  dst_port: string;
  chains: string[];
  rule: string;
  upload: number;
  download: number;
  start: string;
};

export type ScanResult = {
  endpoints: { host: string; port: number; rtt_ms: number }[];
  probed: number;
  skipped_quarantined: number;
  duration_ms: number;
};

export type Preset = { jc: number; jmin: number; jmax: number; s1: number; s2: number; h1: number; h2: number; h3: number; h4: number };
export type SrsResult = { updated_tags: string[]; failed_tags: string[]; last_updated_epoch_ms: number };
export type ServerPing = { tag: string; reachable: boolean; latency_ms: number; detail: string };
export type RelayPreset = { id: string; name: string; region: string; proxy_ip: string; description: string; outbound_tag: string };
export type SmartDnsPreset = { host: string; title: string; description: string };
export type SubscriptionPreset = { id: string; name: string; region: string; url: string; description: string; protocols: string };
export type CleanCatalog = { relays: RelayPreset[]; edge_ips: string[]; smart_dns: SmartDnsPreset[]; subscriptions: SubscriptionPreset[] };
export type QuarantineEntry = { address: string; reason: string; expires_at_ms: number };
export type NetworkProfile = { key: string; best_channel: string; udp_blocked: boolean; endpoint: string | null };

export type CustomServerNode = {
  id: string;
  name: string;
  protocol: "vless_reality" | "vless_ws" | "hysteria2" | "tuic" | "trojan" | "shadowsocks" | "wireguard" | "socks5" | "http_proxy" | "ssh" | "anytls";
  server: string;
  port: number;
  enabled: boolean;
  region?: string;
  country_code?: string;
  uuid_or_password?: string;
  sni?: string;
  flow?: string;
  public_key?: string;
  short_id?: string;
  fingerprint?: string;
  ws_path?: string;
  ws_host?: string;
  obfs_type?: string;
  obfs_password?: string;
  grpc_service_name?: string;
  http_upgrade?: boolean;
  congestion_control?: string;
  ss_method?: string;
  wg_private_key?: string;
  wg_peer_public_key?: string;
  wg_address_v4?: string;
  wg_address_v6?: string;
  wg_reserved?: number[];
  quality_score?: number;
  verified_hf?: boolean;
  verified_claude?: boolean;
  verified_telegram?: boolean;
  verified_youtube?: boolean;
  last_latency_ms?: number;
  source_feed?: string;
  pinned?: boolean;
  last_verified_ms?: number;
};

export type TransportProfileSettings = {
  tun_mtu: number;
  block_quic: boolean;
  ipv4_only_mode: boolean;
  fake_ip_enabled: boolean;
  dns_routing_mode: "smart_direct_dot" | "tunneled";
  tls_fragment_preset: "clean" | "balanced" | "strong";
  strict_route: boolean;
  urltest_interval_sec: number;
  urltest_tolerance_ms: number;
};

export type SiteTroubleshootResult = {
  domain: string;
  direct_status: number | null;
  direct_latency_ms: number;
  direct_error: string | null;
  proxy_status: number | null;
  proxy_latency_ms: number;
  proxy_error: string | null;
  routed_outbound: string;
  verdict: string;
  suggestion: string;
};

export type MeshSettings = {
  enabled: boolean;
  smart_exit: boolean;
  multi_hop: boolean;
  max_country_groups: number;
  max_paths_per_country: number;
  max_entries: number;
  max_global_paths: number;
  prefer_verified: boolean;
  auto_refresh: boolean;
};

export type MeshPath = {
  outbound_tag: string;
  kind: "direct" | "chain" | string;
  exit_tag: string;
  entry_tag: string | null;
  country_code: string;
  score: number;
  estimated_rtt_ms: number;
};

export type MeshCountryGroup = {
  country_code: string;
  country_name: string;
  group_tag: string;
  rule_set_tag: string;
  path_tags: string[];
  exit_count: number;
};

export type MeshPlan = {
  enabled: boolean;
  generated_at_ms: number;
  total_candidates: number;
  usable_nodes: number;
  entry_tags: string[];
  paths: MeshPath[];
  country_groups: MeshCountryGroup[];
  global_group_tags: string[];
  geo_rule_set_tags: string[];
  warnings: string[];
};

export type MeshCountryCard = {
  code: string;
  name: string;
  group_tag: string;
  rule_set_tag?: string;
  exit_count: number;
  path_tags: string[];
};

export type MeshOverview = {
  settings: MeshSettings;
  plan: MeshPlan;
  countries: MeshCountryCard[];
  node_count: number;
};

export const defaultMeshSettings = (): MeshSettings => ({
  enabled: false,
  smart_exit: true,
  multi_hop: true,
  max_country_groups: 14,
  max_paths_per_country: 3,
  max_entries: 5,
  max_global_paths: 8,
  prefer_verified: true,
  auto_refresh: true,
});

export type ProfileForm = {
  clash_secret: string;
  warp_private_key: string;
  warp_ipv6: string;
  warp_server: string;
  warp_port: number;
  reserved: [number, number, number];
  jc: number;
  jmin: number;
  jmax: number;
  worker_server: string;
  worker_uuid: string;
  worker_domain: string;
  proxy_ip: string;
  smart_dns_host: string;
  fallback_dns_host: string;
  tls_fragment_enabled: boolean;
  watchdog_enabled: boolean;
  auto_refresh_hours: number;
  geoip_ru_direct: boolean;
  active_scenario: string;
  auto_connect_untrusted_wifi: boolean;
  trusted_wifi_ssids: string;
  kill_switch_enabled: boolean;
  global_hotkey: string;
  hotspot_user: string;
  hotspot_password: string;
  youtube_channel: string;
  telegram_channel: string;
  claude_channel: string;
  ai_general_channel: string;
  huggingface_channel: string;
  process_proxy: string;
  process_direct: string;
  full_tunnel_mode: boolean;
  dns_only_mode: boolean;
  data_saver_enabled: boolean;
  ai_guard_openai: boolean;
  ai_guard_gemini: boolean;
  custom_proxy_domains: string;
  custom_direct_domains: string;
  extra_worker_relays: string[];
  backup_proxy_ips: string[];
  custom_servers: CustomServerNode[];
  subscription_urls: string[];
  preferred_server_tag: string;
  transit_mode: boolean;
  cloudflare_free_mode: boolean;
  warp_masque_enabled: boolean;
  bypass_ai_extended: boolean;
  bypass_dev_cloud: boolean;
  bypass_productivity: boolean;
  bypass_social_comm: boolean;
  bypass_media_travel: boolean;
  bypass_google_auth: boolean;
  transport_override: "auto" | "wifi" | "mobile";
  wifi_profile: TransportProfileSettings;
  mobile_profile: TransportProfileSettings;
  mesh: MeshSettings;
};

export type ClashProxyState = {
  primary_now?: string;
  non_worker_now?: string;
  huggingface_now?: string;
  claude_now?: string;
  mesh_auto_now?: string;
  mesh_group_now?: string;
  mesh_path_now?: string;
};

export type ToastItem = {
  id: number;
  text: string;
  kind: "info" | "success" | "error";
};

export type SpeedPoint = { up: number; down: number };
export type DailyTraffic = { date: string; upload_bytes: number; download_bytes: number };
export type QuickProbeResult = {
  ok: boolean;
  latency_ms: number;
  exit_ip: string | null;
  detail: string;
};

export type SpeedtestResult = {
  ok: boolean;
  ttfb_ms: number;
  download_mbps: number;
  bytes_read: number;
  duration_ms: number;
  endpoint: string;
  error: string | null;
};

export type UiTheme = "dark" | "light";
export type UiAccent = "sky" | "emerald" | "violet" | "amber";

export const initialStatus: TunnelStatus = {
  running: false,
  active_channel: "Не подключено",
  core_path: null,
  config_path: null,
  service_pipe: "\\\\.\\pipe\\RoadShieldCore",
  uptime_seconds: 0,
  mixed_port: 10808,
  clash_port: 9090,
};

export const initialProfile: ProfileForm = {
  clash_secret: "",
  warp_private_key: "",
  warp_ipv6: "",
  warp_server: "162.159.192.1",
  warp_port: 2408,
  reserved: [0, 0, 0],
  jc: 4,
  jmin: 40,
  jmax: 80,
  worker_server: "",
  worker_uuid: "",
  worker_domain: "",
  proxy_ip: "",
  smart_dns_host: "dns.google",
  fallback_dns_host: "freedns.controld.com",
  tls_fragment_enabled: false,
  watchdog_enabled: true,
  auto_refresh_hours: 12,
  geoip_ru_direct: true,
  active_scenario: "",
  auto_connect_untrusted_wifi: false,
  trusted_wifi_ssids: "",
  kill_switch_enabled: false,
  global_hotkey: "Control+Alt+R",
  hotspot_user: "rsuser",
  hotspot_password: "",
  youtube_channel: "warp-amnezia-out",
  telegram_channel: "warp-amnezia-out",
  claude_channel: "cf-worker-vless-out",
  ai_general_channel: "primary-auto-out",
  huggingface_channel: "primary-auto-out",
  process_proxy: "Antigravity.exe",
  process_direct: "",
  full_tunnel_mode: false,
  dns_only_mode: false,
  data_saver_enabled: true,
  ai_guard_openai: true,
  ai_guard_gemini: true,
  custom_proxy_domains: "",
  custom_direct_domains: "",
  extra_worker_relays: [],
  backup_proxy_ips: [],
  custom_servers: [],
  subscription_urls: [],
  preferred_server_tag: "",
  transit_mode: true,
  cloudflare_free_mode: false,
  warp_masque_enabled: false,
  bypass_ai_extended: true,
  bypass_dev_cloud: true,
  bypass_productivity: true,
  bypass_social_comm: true,
  bypass_media_travel: true,
  bypass_google_auth: true,
  transport_override: "auto",
  wifi_profile: {
    tun_mtu: 1400,
    block_quic: true,
    ipv4_only_mode: true,
    fake_ip_enabled: false,
    dns_routing_mode: "smart_direct_dot",
    tls_fragment_preset: "balanced",
    strict_route: true,
    urltest_interval_sec: 180,
    urltest_tolerance_ms: 150,
  },
  mobile_profile: {
    tun_mtu: 1280,
    block_quic: true,
    ipv4_only_mode: true,
    fake_ip_enabled: false,
    dns_routing_mode: "smart_direct_dot",
    tls_fragment_preset: "balanced",
    strict_route: false,
    urltest_interval_sec: 60,
    urltest_tolerance_ms: 120,
  },
  mesh: defaultMeshSettings(),
};
