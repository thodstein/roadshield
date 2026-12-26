import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { renderQrSvg } from "./qr";

type TunnelStatus = {
  running: boolean;
  active_channel: string;
  core_path: string | null;
  config_path: string | null;
  service_pipe: string;
  uptime_seconds: number;
  mixed_port?: number;
  clash_port?: number;
};

type HealthItem = { service: string; status: string; latency_ms: number; detail: string };
type ClaudeSafety = { safe: boolean; indicator: string; warning: string | null };
type AuditResult = {
  direct_ip: string | null;
  exit_ip: { ip: string; country: string | null; org: string | null } | null;
  dns_resolver: string | null;
  exit_ipv6?: string | null;
  leak_status?: string;
  leak_detail?: string;
  error: string | null;
};
type WatchdogStatus = {
  enabled: boolean;
  last_check_ms: number;
  last_ok_ms: number;
  consecutive_failures: number;
  auto_switches: number;
  last_event: string;
  events: string[];
};
type DesktopUpdateManifest = {
  version: string;
  setupUrl: string;
  sha256: string;
  sizeBytes: number;
  notes: string;
  publishedAt: string;
};
type DesktopUpdateInfo = {
  available: boolean;
  current_version: string;
  manifest?: DesktopUpdateManifest;
};
type Sniffed = { host: string; route: "Direct" | "Proxy" | "Blocked"; last_seen_ms: number };
type ScanResult = {
  endpoints: { host: string; port: number; rtt_ms: number }[];
  probed: number;
  skipped_quarantined: number;
  duration_ms: number;
};
type Preset = { jc: number; jmin: number; jmax: number; s1: number; s2: number; h1: number; h2: number; h3: number; h4: number };
type SrsResult = { updated_tags: string[]; failed_tags: string[]; last_updated_epoch_ms: number };
type ServerPing = { tag: string; reachable: boolean; latency_ms: number; detail: string };
type RelayPreset = { id: string; name: string; region: string; proxy_ip: string; description: string; outbound_tag: string };
type SmartDnsPreset = { host: string; title: string; description: string };
type SubscriptionPreset = { id: string; name: string; region: string; url: string; description: string; protocols: string };
type CleanCatalog = { relays: RelayPreset[]; edge_ips: string[]; smart_dns: SmartDnsPreset[]; subscriptions: SubscriptionPreset[] };
type QuarantineEntry = { address: string; reason: string; expires_at_ms: number };
type NetworkProfile = { key: string; best_channel: string; udp_blocked: boolean; endpoint: string | null };
type CustomServerNode = {
  id: string;
  name: string;
  protocol: "vless_reality" | "vless_ws" | "hysteria2" | "tuic" | "trojan" | "shadowsocks" | "wireguard" | "socks5" | "http_proxy" | "ssh";
  server: string;
  port: number;
  enabled: boolean;
  region?: string;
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

type ProfileForm = {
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
  bypass_ai_extended: boolean;
  bypass_dev_cloud: boolean;
  bypass_productivity: boolean;
  bypass_social_comm: boolean;
  bypass_media_travel: boolean;
};

const initialStatus: TunnelStatus = {
  running: false,
  active_channel: "Не подключено",
  core_path: null,
  config_path: null,
  service_pipe: "\\\\.\\pipe\\RoadShieldCore",
  uptime_seconds: 0,
  mixed_port: 10808,
  clash_port: 9090,
};

const protocolBadge = (proto: CustomServerNode["protocol"]) => {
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
  }
};

const buildShareUri = (node: CustomServerNode): string => {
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
    default:
      return `${node.server}:${node.port}`;
  }
};

const formatRate = (bps: number) => {
  if (bps < 1024) return `${Math.round(bps)} Б/с`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} КБ/с`;
  return `${(bps / (1024 * 1024)).toFixed(2)} МБ/с`;
};

const tierForScore = (score: number) => (score >= 80 ? "S" : score >= 62 ? "A" : score >= 45 ? "B" : "C");

const tierStyle = (tier: string) => {
  switch (tier) {
    case "S": return "bg-rs-green/20 text-rs-green";
    case "A": return "bg-rs-accent/20 text-rs-accent";
    case "B": return "bg-rs-yellow/20 text-rs-yellow";
    default: return "bg-slate-700/60 text-slate-300";
  }
};

const customTag = (id: string) =>
  `custom-${id.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "node"}`;

const toCsv = (value: unknown): string => {
  if (Array.isArray(value)) return value.map((item) => String(item).trim()).filter(Boolean).join(", ");
  if (typeof value === "string") return value;
  return "";
};

const formatTimer = (secs: number) => {
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
};

export default function App() {
  const [tab, setTab] = useState<"home" | "servers" | "routes" | "settings">("home");
  const [profile, setProfile] = useState<ProfileForm>({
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
    bypass_ai_extended: true,
    bypass_dev_cloud: true,
    bypass_productivity: true,
    bypass_social_comm: true,
    bypass_media_travel: true,
  });
  const [profileSaved, setProfileSaved] = useState(false);
  const [status, setStatus] = useState<TunnelStatus>(initialStatus);
  const [serviceOnline, setServiceOnline] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [health, setHealth] = useState<HealthItem[]>([]);
  const [claude, setClaude] = useState<ClaudeSafety | null>(null);
  const [audit, setAudit] = useState<AuditResult | null>(null);
  const [sniffer, setSniffer] = useState<Sniffed[]>([]);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [edgePings, setEdgePings] = useState<ServerPing[]>([]);
  const [pings, setPings] = useState<Record<string, ServerPing>>({});
  const [catalog, setCatalog] = useState<CleanCatalog>({ relays: [], edge_ips: [], smart_dns: [], subscriptions: [] });
  const [selectedFeeds, setSelectedFeeds] = useState<string[]>(["slxkware-white", "zieng-vless", "igareck-mobile", "igareck-black", "zieng-lite", "barry-far-trojan"]);
  const [customSubUrl, setCustomSubUrl] = useState("");
  const [dpiOnly, setDpiOnly] = useState(true);
  const [showWorkerDrawer, setShowWorkerDrawer] = useState(false);
  const [preset, setPreset] = useState<Preset | null>(null);
  const [srs, setSrs] = useState<SrsResult | null>(null);
  const [uriInput, setUriInput] = useState("");
  const [newDomain, setNewDomain] = useState("");
  const [newDomainRoute, setNewDomainRoute] = useState<"PROXY" | "DIRECT">("PROXY");
  const [quarantine, setQuarantine] = useState<QuarantineEntry[]>([]);
  const [netProfiles, setNetProfiles] = useState<NetworkProfile[]>([]);
  const [coreLogs, setCoreLogs] = useState<string[]>([]);
  const [showLogs, setShowLogs] = useState(false);
  const [showSecrets, setShowSecrets] = useState(false);
  const [backupPassword, setBackupPassword] = useState("");
  const [backupPayload, setBackupPayload] = useState("");
  const [backupBlob, setBackupBlob] = useState("");
  const [peerHost, setPeerHost] = useState("192.168.43.1");
  const [syncPin, setSyncPin] = useState("");
  const [showPin, setShowPin] = useState(false);
  const [helloLock, setHelloLock] = useState(false);
  const [syncResult, setSyncResult] = useState("");
  const [peers, setPeers] = useState<{ fullname: string; addresses: string[]; port: number; version: string | null }[]>([]);
  const [netInfo, setNetInfo] = useState<{ network_key: string; ssid: string; is_wifi: boolean; is_new_wifi: boolean; competing_vpn?: string | null } | null>(null);
  const [svcDiag, setSvcDiag] = useState<{ reachable: boolean; installed: boolean; version_matches: boolean } | null>(null);
  const [clashProxies, setClashProxies] = useState<{ primary_now?: string; non_worker_now?: string; huggingface_now?: string; claude_now?: string }>({});
  const [autostart, setAutostart] = useState(false);
  const [speedUp, setSpeedUp] = useState(0);
  const [speedDown, setSpeedDown] = useState(0);
  const [activeConns, setActiveConns] = useState(0);
  const lastStatsRef = useRef<{ up: number; down: number; ts: number } | null>(null);
  const [showProcesses, setShowProcesses] = useState(false);
  const [runningProcesses, setRunningProcesses] = useState<string[]>([]);
  const [procFilter, setProcFilter] = useState("");
  const [smartDnsPings, setSmartDnsPings] = useState<Record<string, ServerPing>>({});
  const [showSyncQr, setShowSyncQr] = useState(false);
  const [watchdog, setWatchdog] = useState<WatchdogStatus | null>(null);
  const [desktopUpdate, setDesktopUpdate] = useState<DesktopUpdateInfo | null>(null);

  const parseLoadedProfile = useCallback((raw: string, prev: ProfileForm): ProfileForm => {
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
      bypass_ai_extended: Boolean(parsed.bypass_ai_extended ?? prev.bypass_ai_extended),
      bypass_dev_cloud: Boolean(parsed.bypass_dev_cloud ?? prev.bypass_dev_cloud),
      bypass_productivity: Boolean(parsed.bypass_productivity ?? prev.bypass_productivity),
      bypass_social_comm: Boolean(parsed.bypass_social_comm ?? prev.bypass_social_comm),
      bypass_media_travel: Boolean(parsed.bypass_media_travel ?? prev.bypass_media_travel),
    };
  }, []);

  const refresh = useCallback(async () => {
    try {
      setStatus(await invoke<TunnelStatus>("get_status"));
      setProfileSaved(await invoke<boolean>("profile_configured"));
      setHelloLock(await invoke<boolean>("hello_lock_state"));
      void invoke<WatchdogStatus>("get_watchdog_status").then(setWatchdog).catch(() => {});
      try {
        await invoke<string>("ping_service");
        setServiceOnline(true);
      } catch {
        setServiceOnline(false);
      }
    } catch (err) {
      setMessage(`Нет связи с ядром Tauri: ${String(err)}`);
    }
  }, []);

  useEffect(() => {
    void refresh();
    void invoke<CleanCatalog>("get_clean_catalog").then(setCatalog).catch(() => {});
    void invoke<QuarantineEntry[]>("get_quarantine").then(setQuarantine).catch(() => {});
    void invoke<NetworkProfile[]>("get_network_profiles").then(setNetProfiles).catch(() => {});
    void invoke<{ network_key: string; ssid: string; is_wifi: boolean; is_new_wifi: boolean; competing_vpn?: string | null }>("get_current_network_info").then(setNetInfo).catch(() => {});
    void invoke<{ reachable: boolean; installed: boolean; version_matches: boolean }>("get_service_diagnostics").then(setSvcDiag).catch(() => {});
    void invoke<boolean>("get_autostart_enabled").then(setAutostart).catch(() => {});
    void invoke<string>("load_profile")
      .then((raw) => setProfile((prev) => parseLoadedProfile(raw, prev)))
      .catch(() => {});
    const timer = setInterval(() => void refresh(), 3000);
    return () => clearInterval(timer);
  }, [refresh, parseLoadedProfile]);

  useEffect(() => {
    if (!status.running) {
      setSpeedUp(0);
      setSpeedDown(0);
      setActiveConns(0);
      lastStatsRef.current = null;
      return;
    }
    const poll = async () => {
      try {
        const s = await invoke<{ upload_total: number; download_total: number; active_connections: number }>("get_clash_stats");
        const px = await invoke<{ primary_now?: string; non_worker_now?: string; huggingface_now?: string; claude_now?: string }>("get_clash_proxies");
        setClashProxies(px);
        const now = Date.now();
        setActiveConns(s.active_connections);
        const prev = lastStatsRef.current;
        if (prev && now > prev.ts) {
          const dt = (now - prev.ts) / 1000;
          setSpeedUp(Math.max(0, (s.upload_total - prev.up) / dt));
          setSpeedDown(Math.max(0, (s.download_total - prev.down) / dt));
        }
        lastStatsRef.current = { up: s.upload_total, down: s.download_total, ts: now };
      } catch {
        // Ignore transient Clash API misses
      }
    };
    void poll();
    const timer = setInterval(() => void poll(), 2000);
    return () => clearInterval(timer);
  }, [status.running]);

  const run = async (label: string, action: () => Promise<void>) => {
    setBusy(true);
    setMessage("");
    try {
      await action();
    } catch (err) {
      setMessage(`${label}: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const buildPayload = (p: ProfileForm) => ({
    ...p,
    process_proxy: p.process_proxy.split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
    process_direct: p.process_direct.split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
    custom_proxy_domains: p.custom_proxy_domains.split(/[,\n]/).map((s) => s.trim().toLowerCase()).filter(Boolean),
    custom_direct_domains: p.custom_direct_domains.split(/[,\n]/).map((s) => s.trim().toLowerCase()).filter(Boolean),
  });

  const persistProfile = async (next: ProfileForm, notice?: string) => {
    setProfile(next);
    const savedMsg = await invoke<string>("save_profile", { profileJson: JSON.stringify(buildPayload(next)) });
    setProfileSaved(true);
    if (notice) setMessage(notice);
    else setMessage(savedMsg);
  };

  const setField = <K extends keyof ProfileForm>(key: K, value: ProfileForm[K]) => {
    setProfile((prev) => ({ ...prev, [key]: value }));
  };

  const toggleTunnel = () =>
    run("Туннель", async () => {
      setMessage(await invoke<string>("toggle_tunnel"));
      await refresh();
    });

  const fixConnection = () =>
    run("Починить связь", async () => {
      setMessage(await invoke<string>("fix_connection"));
      await refresh();
    });

  const runHealth = () =>
    run("Светофор", async () => {
      setHealth(await invoke<HealthItem[]>("check_health"));
      setClaude(await invoke<ClaudeSafety>("check_claude_safety"));
      setQuarantine(await invoke<QuarantineEntry[]>("get_quarantine"));
    });

  const runAudit = () =>
    run("IP & DNS Audit", async () => {
      setAudit(await invoke<AuditResult>("run_ip_dns_audit"));
    });

  const runSniffer = () =>
    run("Сниффер", async () => {
      setSniffer(await invoke<Sniffed[]>("fetch_sniffer", { clashSecret: "" }));
    });

  const addDomain = (domain: string, route: "PROXY" | "DIRECT") =>
    run("Домен", async () => {
      const msg = await invoke<string>("add_custom_domain", { domain, route });
      const raw = await invoke<string>("load_profile");
      setProfile((prev) => parseLoadedProfile(raw, prev));
      setMessage(msg);
      if (domain === newDomain) setNewDomain("");
    });

  const runPingAll = () =>
    run("Пинг серверов", async () => {
      const results = await invoke<ServerPing[]>("ping_servers", {
        warpServer: profile.warp_server,
        warpPort: profile.warp_port,
        workerServer: profile.worker_server,
        customServers: profile.custom_servers,
      });
      const map: Record<string, ServerPing> = {};
      for (const item of results) map[item.tag] = item;
      setPings(map);
      const alive = results.filter((r) => r.reachable).length;
      setMessage(`Доступно серверов: ${alive}/${results.length}`);
    });

  const runEdgeScan = () =>
    run("Сканер Edge IP", async () => {
      const results = await invoke<ServerPing[]>("scan_edge_ips");
      setEdgePings(results);
      const best = results.find((r) => r.reachable);
      if (best) {
        const next = { ...profile, worker_server: best.tag };
        if (profileSaved) {
          await persistProfile(next, `Лучший Edge IP: ${best.tag} (${best.latency_ms} мс)`);
        } else {
          setProfile(next);
          setMessage(`Лучший Edge IP: ${best.tag} (${best.latency_ms} мс)`);
        }
      } else {
        setMessage("Рабочие Cloudflare Edge IP не найдены");
      }
    });

  const runScan = () =>
    run("Сканер WARP", async () => {
      const qAddrs = quarantine.map((q) => q.address);
      setScan(await invoke<ScanResult>("scan_warp_endpoints", { quarantined: qAddrs }));
    });

  const runPreset = () =>
    run("Пресет AmneziaWG", async () => {
      const p = await invoke<Preset>("regenerate_amnezia_preset");
      setPreset(p);
      setProfile((prev) => ({ ...prev, jc: p.jc, jmin: p.jmin, jmax: p.jmax }));
    });

  const runSrs = () =>
    run("Обновление .srs", async () => {
      setSrs(await invoke<SrsResult>("update_srs", { targetDir: "rules" }));
    });

  const runDiscover = () =>
    run("Подбор и глубокая проверка серверов", async () => {
      const res = await invoke<{
        nodes: CustomServerNode[];
        fetched: number;
        alive: number;
        verified_clean: number;
        quarantined_count: number;
      }>("discover_quality_servers", {
        feedIds: selectedFeeds,
        customUrl: customSubUrl.trim() || null,
        dpiResistantOnly: dpiOnly,
        deepVerify: true,
      });
      if (res.nodes.length === 0) {
        setMessage(`Проверено ${res.fetched}, доступных DPI-стойких серверов не найдено`);
        return;
      }
      const pinnedOld = profile.custom_servers.filter((old) => old.pinned);
      const mergedMap = new Map<string, CustomServerNode>();
      for (const node of [...pinnedOld, ...res.nodes, ...profile.custom_servers]) {
        const key = `${node.server}:${node.port}`;
        const existing = mergedMap.get(key);
        if (!existing) {
          mergedMap.set(key, node);
        } else if (existing.pinned && !node.pinned) {
          mergedMap.set(key, { ...node, pinned: true });
        }
      }
      const merged = Array.from(mergedMap.values())
        .sort((a, b) => Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)))
        .slice(0, 32);
      const next = { ...profile, custom_servers: merged };
      if (profileSaved) {
        await persistProfile(
          next,
          `Отобрано ${res.nodes.length} (чистых HF+Claude+TG: ${res.verified_clean}, карантин: ${res.quarantined_count})`,
        );
      } else {
        setProfile(next);
        setMessage(`Отобрано ${res.nodes.length} (сохраните профиль)`);
      }
    });

  const runDeepVet = () =>
    run("Глубокий тест серверов (HF / Claude / TG / YT)", async () => {
      const res = await invoke<{
        nodes: CustomServerNode[];
        verified_clean: number;
        quarantined_count: number;
      }>("vet_existing_servers");
      const next = { ...profile, custom_servers: res.nodes };
      if (profileSaved) {
        await persistProfile(next, `Проверено: ${res.nodes.length}, полностью чистых: ${res.verified_clean}`);
      } else {
        setProfile(next);
      }
    });

  const toggleRelay = (relay: RelayPreset) =>
    run("Региональный релей", async () => {
      const exists = profile.extra_worker_relays.includes(relay.id);
      const nextRelays = exists
        ? profile.extra_worker_relays.filter((id) => id !== relay.id)
        : [...profile.extra_worker_relays, relay.id];
      const backups = catalog.relays
        .filter((r) => nextRelays.includes(r.id) && r.proxy_ip.toLowerCase() !== profile.proxy_ip.toLowerCase())
        .map((r) => r.proxy_ip);
      const next: ProfileForm = {
        ...profile,
        extra_worker_relays: nextRelays,
        backup_proxy_ips: backups,
        preferred_server_tag: exists && profile.preferred_server_tag === relay.outbound_tag ? "" : profile.preferred_server_tag,
      };
      if (profileSaved) {
        await persistProfile(next, `${exists ? "Отключён" : "Добавлен"} сервер: ${relay.name}`);
      } else {
        setProfile(next);
      }
    });

  const importUris = (overrideText?: string) =>
    run("Импорт серверов", async () => {
      const payload = (overrideText ?? uriInput).trim();
      if (!payload) return;
      const res = await invoke<{ nodes: CustomServerNode[]; errors: string[] }>("import_server_uris", { rawText: payload });
      const merged = [
        ...profile.custom_servers.filter((old) => !res.nodes.some((n) => n.id === old.id)),
        ...res.nodes,
      ];
      const next = { ...profile, custom_servers: merged };
      setUriInput("");
      if (profileSaved) {
        await persistProfile(next, `Импортировано серверов: ${res.nodes.length}`);
      } else {
        setProfile(next);
        setMessage(`Импортировано серверов: ${res.nodes.length} (сохраните профиль)`);
      }
    });

  const removeServer = (id: string) =>
    run("Удаление сервера", async () => {
      const tag = customTag(id);
      const next = {
        ...profile,
        custom_servers: profile.custom_servers.filter((n) => n.id !== id),
        preferred_server_tag: profile.preferred_server_tag === tag ? "" : profile.preferred_server_tag,
      };
      if (profileSaved) await persistProfile(next, "Сервер удалён");
      else setProfile(next);
    });

  const togglePin = (id: string) =>
    run("Закрепление", async () => {
      const msg = await invoke<string>("toggle_pin_server", { id });
      const raw = await invoke<string>("load_profile");
      setProfile((prev) => parseLoadedProfile(raw, prev));
      setMessage(msg);
    });

  const checkDesktopUpdate = () =>
    run("Проверка обновления", async () => {
      const info = await invoke<DesktopUpdateInfo>("check_desktop_update");
      setDesktopUpdate(info);
      setMessage(
        info.available && info.manifest
          ? `Доступно обновление RoadShield v${info.manifest.version}`
          : `Установлена актуальная версия v${info.current_version}`,
      );
    });

  const installDesktopUpdate = () =>
    run("Установка обновления", async () => {
      if (!desktopUpdate?.manifest) return;
      const msg = await invoke<string>("install_desktop_update", { manifest: desktopUpdate.manifest });
      setMessage(msg);
    });

  const selectPreferred = (tag: string) =>
    run("Выбор узла", async () => {
      const normalized = !tag || tag === "auto" ? "auto" : tag;
      const msg = await invoke<string>("select_active_server", { tag: normalized });
      setProfile((prev) => ({ ...prev, preferred_server_tag: normalized }));
      setMessage(msg);
      await refresh();
      if (status.running) {
        const px = await invoke<{ primary_now?: string; non_worker_now?: string; huggingface_now?: string; claude_now?: string }>("get_clash_proxies");
        setClashProxies(px);
      }
    });

  const selectSmartDns = (host: string) =>
    run("Smart DNS", async () => {
      const msg = await invoke<string>("select_smart_dns", { host });
      setProfile((prev) => ({ ...prev, smart_dns_host: host }));
      setMessage(msg);
      await refresh();
    });

  const runDnsProbe = () =>
    run("Пинг DNS", async () => {
      const list = await invoke<ServerPing[]>("probe_smart_dns_presets");
      const map: Record<string, ServerPing> = {};
      for (const item of list) map[item.tag] = item;
      setSmartDnsPings(map);
      const best = list.find((item) => item.reachable);
      setMessage(best ? `Быстрейший DNS: ${best.tag} (${best.latency_ms} мс)` : "DNS-серверы не ответили");
    });

  const refreshLogs = () =>
    run("Логи ядра", async () => {
      setCoreLogs(await invoke<string[]>("get_core_logs"));
      setShowLogs(true);
    });

  const saveProfile = () => run("Сохранение профиля", async () => persistProfile(profile));

  const loadProfile = () =>
    run("Загрузка профиля", async () => {
      const raw = await invoke<string>("load_profile");
      setProfile((prev) => parseLoadedProfile(raw, prev));
      setMessage("Профиль загружен (DPAPI)");
    });

  const openProcessPicker = () =>
    run("Процессы Windows", async () => {
      const list = await invoke<string[]>("list_running_processes");
      setRunningProcesses(list);
      setShowProcesses(true);
    });

  const addProcessToField = (field: "process_proxy" | "process_direct", exe: string) => {
    const items = profile[field].split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
    if (!items.some((i) => i.toLowerCase() === exe.toLowerCase())) {
      setField(field, [...items, exe].join(", "));
      setMessage(`${exe} добавлен в ${field === "process_proxy" ? "туннель" : "прямой доступ"}`);
    }
  };

  const syncQrSvg = (() => {
    if (!showSyncQr || syncPin.length !== 6) return null;
    try {
      const host = peerHost.trim() || "192.168.1.10";
      return renderQrSvg(`roadshield-sync://pair?ip=${host}&port=45873&pin=${syncPin}`, 4, 2);
    } catch {
      return null;
    }
  })();

  const greenCount = health.filter((h) => h.status === "GREEN").length;

  return (
    <div className="flex h-full w-full flex-col gap-2 bg-rs-bg p-3 text-slate-100">
      {/* Header */}
      <header className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-rs-accent/15 ring-1 ring-rs-accent/40">
            <svg viewBox="0 0 24 24" className="h-4 w-4 fill-none stroke-rs-accent" strokeWidth={2}>
              <path d="M12 2L4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3z" />
              <path d="M9 12l2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <div>
            <div className="flex items-center gap-1.5">
              <h1 className="text-sm font-bold tracking-tight text-white">RoadShield</h1>
              <span className={`h-2 w-2 rounded-full ${status.running ? "bg-rs-green" : "bg-slate-500"}`} />
            </div>
            <p className="text-[10px] text-slate-400">
              v1.5.0 • {serviceOnline ? "CoreService OK" : "Portable"}
              {netInfo?.ssid ? ` • ${netInfo.ssid}` : ""}
              {status.running && status.mixed_port && status.mixed_port !== 10808 ? ` • :${status.mixed_port}` : ""}
            </p>
          </div>
        </div>
        <nav className="flex rounded-xl border border-rs-border bg-rs-surface p-0.5">
          {([
            ["home", "Главная"],
            ["servers", "Серверы"],
            ["routes", "Маршруты"],
            ["settings", "Опции"],
          ] as const).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded-lg px-2 py-1 text-[10px] font-medium transition ${
                tab === key ? "bg-rs-accent text-slate-950" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {label}
            </button>
          ))}
        </nav>
      </header>

      {netInfo?.competing_vpn && (
        <div className="rounded-xl border border-rs-yellow/40 bg-rs-yellow/10 px-2.5 py-1.5 text-[10px] text-amber-200">
          Обнаружен другой VPN-адаптер (<span className="font-mono">{netInfo.competing_vpn}</span>). Если сайты не открываются — отключите его перед запуском TUN.
        </div>
      )}

      {svcDiag && (!svcDiag.reachable || !svcDiag.version_matches) && (
        <div className="flex items-center gap-2 rounded-xl border border-rs-yellow/40 bg-rs-yellow/10 px-2.5 py-1.5 text-[10px] text-amber-200">
          <span className="flex-1">
            {!svcDiag.reachable
              ? "Служба RoadShieldCoreService не запущена (портативный режим без TUN)."
              : "Установлена старая версия RoadShieldCoreService."}
          </span>
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              void run("Установка службы", async () => {
                setMessage(await invoke<string>("install_or_update_core_service"));
                setSvcDiag(await invoke("get_service_diagnostics"));
              })
            }
            className="rs-btn shrink-0 py-0.5 text-[9px]"
          >
            Обновить (UAC)
          </button>
        </div>
      )}

      {desktopUpdate?.available && desktopUpdate.manifest && (
        <div className="flex items-center gap-2 rounded-xl border border-rs-green/40 bg-rs-green/10 px-2.5 py-1.5 text-[10px] text-emerald-200">
          <span className="flex-1">
            Доступна версия <strong>v{desktopUpdate.manifest.version}</strong> (проверка SHA-256).
          </span>
          <button type="button" disabled={busy} onClick={() => void installDesktopUpdate()} className="rs-btn-primary shrink-0 py-0.5 text-[9px]">
            Установить
          </button>
        </div>
      )}

      {message && (
        <div className="flex items-center gap-2 rounded-xl border border-rs-accent/35 bg-rs-elevated px-2.5 py-1.5 text-[11px] text-sky-100">
          <span className="flex-1 break-words">{message}</span>
          <button type="button" onClick={() => setMessage("")} className="text-[10px] text-slate-400 hover:text-white">
            ✕
          </button>
        </div>
      )}

      {/* TAB: HOME */}
      {tab === "home" && (
        <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5">
          <section className="rs-card flex flex-col items-center gap-2.5 py-5">
            <div className="relative flex h-32 w-32 items-center justify-center">
              <div
                className={`absolute inset-0 rounded-full ${
                  status.running
                    ? "bg-rs-green/15"
                    : busy
                      ? "rs-pulse-ring bg-rs-yellow/20"
                      : "bg-rs-accent/10"
                }`}
              />
              <button
                type="button"
                onClick={() => void toggleTunnel()}
                disabled={busy}
                className={`relative flex h-24 w-24 flex-col items-center justify-center rounded-full border-2 transition hover:scale-105 disabled:opacity-60 ${
                  status.running
                    ? "border-rs-green bg-rs-green/20 text-rs-green"
                    : busy
                      ? "border-rs-yellow bg-rs-yellow/20 text-rs-yellow"
                      : "border-rs-accent bg-rs-accent/15 text-rs-accent"
                }`}
              >
                <svg viewBox="0 0 24 24" className="h-7 w-7 fill-none stroke-current" strokeWidth={2.2}>
                  <path d="M12 3v9" strokeLinecap="round" />
                  <path d="M6.8 6.8a8 8 0 1010.4 0" strokeLinecap="round" />
                </svg>
                <span className="mt-0.5 text-[10px] font-bold tracking-wider">
                  {status.running ? "СТОП" : "СТАРТ"}
                </span>
              </button>
            </div>
            <div className="text-center">
              <p className={`text-sm font-bold ${status.running ? "text-rs-green" : "text-slate-300"}`}>
                {status.running ? "Подключено и защищено" : busy ? "Выполняется…" : "Отключено"}
              </p>
              <p className="mt-0.5 text-[11px] text-slate-400">
                {status.running
                  ? `${status.active_channel} • ${formatTimer(status.uptime_seconds)}`
                  : !profile.preferred_server_tag || profile.preferred_server_tag === "auto"
                    ? `Авто urltest (${profile.custom_servers.length} узлов)`
                    : `Выбран: ${profile.preferred_server_tag}`}
              </p>
              {status.running && (
                <div className="mt-1 space-y-0.5">
                  <p className="font-mono text-[10px] text-sky-300">
                    ↑ {formatRate(speedUp)} &nbsp; ↓ {formatRate(speedDown)} &nbsp; • {activeConns} соед.
                  </p>
                  {(clashProxies.primary_now || clashProxies.non_worker_now) && (
                    <p className="truncate font-mono text-[9px] text-slate-400">
                      Основной: {clashProxies.primary_now || "—"} • HF: {clashProxies.non_worker_now || clashProxies.huggingface_now || "—"}
                    </p>
                  )}
                  {watchdog && (
                    <p className="truncate text-[9px] text-slate-400">
                      Watchdog:{" "}
                      <span className={watchdog.enabled ? (watchdog.consecutive_failures > 0 ? "text-rs-yellow" : "text-rs-green") : "text-slate-500"}>
                        {watchdog.enabled ? (watchdog.consecutive_failures > 0 ? `сбой (${watchdog.consecutive_failures})` : "OK") : "выкл"}
                      </span>
                      {watchdog.auto_switches > 0 ? ` • автопереключ.: ${watchdog.auto_switches}` : ""}
                    </p>
                  )}
                </div>
              )}
            </div>
            <div className="flex w-full gap-1.5 pt-1">
              <button type="button" onClick={() => void fixConnection()} disabled={busy} className="rs-btn flex-1">
                Починить
              </button>
              {status.running ? (
                <button
                  type="button"
                  onClick={() =>
                    void run("Переподбор узла", async () => {
                      await invoke("retest_clash_urltest");
                      const px = await invoke<{ primary_now?: string; non_worker_now?: string; huggingface_now?: string; claude_now?: string }>("get_clash_proxies");
                      setClashProxies(px);
                      setMessage(`Узел обновлён: ${px.primary_now || px.non_worker_now || "auto"}`);
                    })
                  }
                  disabled={busy}
                  className="rs-btn flex-1"
                >
                  Сменить узел
                </button>
              ) : (
                <button type="button" onClick={() => void runHealth()} disabled={busy} className="rs-btn flex-1">
                  Светофор
                </button>
              )}
              <button type="button" onClick={() => void runAudit()} disabled={busy} className="rs-btn flex-1">
                IP &amp; DNS
              </button>
            </div>
          </section>

          <section className="rs-card flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">Выбор сервера</h2>
              <button type="button" onClick={() => setTab("servers")} className="text-[10px] text-rs-accent">
                Все ({profile.custom_servers.filter((n) => n.enabled).length}) →
              </button>
            </div>
            <select
              value={profile.preferred_server_tag || "auto"}
              onChange={(e) => void selectPreferred(e.target.value)}
              disabled={busy}
              className="rs-input text-[11px]"
            >
              <option value="auto">Авто (urltest — лучший узел)</option>
              {profile.custom_servers
                .filter((n) => n.enabled)
                .map((node) => {
                  const tag = customTag(node.id);
                  const lat = pings[tag]?.reachable ? pings[tag].latency_ms : (node.last_latency_ms ?? -1);
                  const tier = tierForScore(node.quality_score ?? 0);
                  const badges = [
                    node.verified_hf ? "HF" : "",
                    node.verified_claude ? "AI" : "",
                    node.verified_telegram ? "TG" : "",
                  ].filter(Boolean).join("/");
                  return (
                    <option key={node.id} value={tag}>
                      [{tier}] {node.region ? `${node.region} • ` : ""}{node.name} ({node.grpc_service_name ? "REALITY gRPC" : node.http_upgrade ? "HTTPUPGRADE" : protocolBadge(node.protocol)}{lat >= 0 ? ` • ${lat}мс` : ""}{badges ? ` • ${badges}` : ""})
                    </option>
                  );
                })}
              <option value="warp-amnezia-out">WARP + AmneziaWG (UDP)</option>
              <option value="cf-worker-vless-out">Cloudflare Worker (резерв)</option>
              {catalog.relays
                .filter((r) => profile.extra_worker_relays.includes(r.id))
                .map((relay) => (
                  <option key={relay.id} value={relay.outbound_tag}>
                    Worker • {relay.region} {relay.name}
                  </option>
                ))}
            </select>
            <div className="flex flex-wrap gap-1">
              <button
                type="button"
                disabled={busy}
                onClick={() => void selectPreferred("auto")}
                className={`rounded-md px-2 py-0.5 text-[10px] transition ${
                  !profile.preferred_server_tag || profile.preferred_server_tag === "auto"
                    ? "bg-rs-accent font-semibold text-slate-950"
                    : "border border-rs-border bg-rs-elevated text-slate-300"
                }`}
              >
                Авто
              </button>
              {profile.custom_servers
                .filter((n) => n.enabled)
                .slice(0, 4)
                .map((node) => {
                  const tag = customTag(node.id);
                  const active = profile.preferred_server_tag === tag || clashProxies.primary_now === tag;
                  return (
                    <button
                      key={node.id}
                      type="button"
                      disabled={busy}
                      onClick={() => void selectPreferred(tag)}
                      className={`max-w-[130px] truncate rounded-md px-2 py-0.5 text-[10px] transition ${
                        active
                          ? "bg-rs-green font-semibold text-slate-950"
                          : "border border-rs-border bg-rs-elevated text-slate-300 hover:border-rs-accent/50"
                      }`}
                    >
                      {node.region ? `${node.region} ` : ""}{node.name}
                    </button>
                  );
                })}
            </div>
          </section>

          <section className="rs-card flex flex-col gap-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">DNS (без Cloudflare)</h2>
              <button type="button" onClick={() => setTab("settings")} className="text-[10px] text-rs-accent">
                Все ({catalog.smart_dns.length}) →
              </button>
            </div>
            <div className="flex flex-wrap gap-1">
              {(catalog.smart_dns.length > 0 ? catalog.smart_dns.slice(0, 8) : []).map((dns) => {
                const active = profile.smart_dns_host.toLowerCase() === dns.host.toLowerCase();
                const ping = smartDnsPings[dns.host];
                return (
                  <button
                    key={dns.host}
                    type="button"
                    disabled={busy}
                    onClick={() => void selectSmartDns(dns.host)}
                    title={dns.description}
                    className={`rounded-md border px-2 py-0.5 text-[9px] font-medium transition ${
                      active
                        ? "border-rs-accent bg-rs-accent text-slate-950 font-semibold"
                        : "border-rs-border bg-rs-elevated text-slate-300 hover:border-rs-accent/50"
                    }`}
                  >
                    {dns.title.split(" ")[0]}
                    {ping?.reachable ? ` ${ping.latency_ms}мс` : ""}
                  </button>
                );
              })}
            </div>
          </section>

          <section className="rs-card flex flex-col gap-2">
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => void persistProfile({ ...profile, full_tunnel_mode: false }, "Режим: Умный (Поездка)").catch((e) => setMessage(String(e)))}
                className={`flex-1 rounded-lg px-2 py-1.5 text-[11px] font-medium transition ${
                  !profile.full_tunnel_mode ? "bg-rs-accent text-slate-950" : "border border-rs-border bg-rs-elevated text-slate-300"
                }`}
              >
                Умный
              </button>
              <button
                type="button"
                onClick={() => void persistProfile({ ...profile, full_tunnel_mode: true }, "Режим: Весь трафик").catch((e) => setMessage(String(e)))}
                className={`flex-1 rounded-lg px-2 py-1.5 text-[11px] font-medium transition ${
                  profile.full_tunnel_mode ? "bg-rs-accent text-slate-950" : "border border-rs-border bg-rs-elevated text-slate-300"
                }`}
              >
                Весь трафик
              </button>
            </div>
            <label className="flex items-center justify-between text-[11px] text-slate-300">
              <span>Роуминг / Экономия (Data Saver)</span>
              <input
                type="checkbox"
                checked={profile.data_saver_enabled}
                onChange={(e) => setField("data_saver_enabled", e.target.checked)}
                className="accent-sky-400"
              />
            </label>
            <div className="grid grid-cols-2 gap-1.5 pt-0.5">
              <button
                type="button"
                onClick={() => void persistProfile({ ...profile, transit_mode: !profile.transit_mode }, !profile.transit_mode ? "Режим поезда: 45 с" : "Обычный режим: 3 мин").catch((e) => setMessage(String(e)))}
                className={`rounded-lg border px-2 py-1 text-[10px] font-medium transition ${
                  profile.transit_mode ? "border-rs-green/50 bg-rs-green/15 text-rs-green" : "border-rs-border bg-rs-elevated text-slate-400"
                }`}
              >
                Режим поезда (45с)
              </button>
              <button
                type="button"
                onClick={() => void persistProfile({ ...profile, cloudflare_free_mode: !profile.cloudflare_free_mode }, !profile.cloudflare_free_mode ? "Режим «Без Cloudflare» вкл." : "Cloudflare/WARP в автопуле").catch((e) => setMessage(String(e)))}
                className={`rounded-lg border px-2 py-1 text-[10px] font-medium transition ${
                  profile.cloudflare_free_mode ? "border-rs-accent/60 bg-rs-accent/20 text-sky-100" : "border-rs-border bg-rs-elevated text-slate-400"
                }`}
              >
                Без Cloudflare
              </button>
            </div>
          </section>

          <section className="rs-card flex flex-col gap-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">Светофор сервисов</h2>
              {health.length > 0 && (
                <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${greenCount >= 5 ? "bg-rs-green/15 text-rs-green" : "bg-rs-yellow/15 text-rs-yellow"}`}>
                  {greenCount}/{health.length}
                </span>
              )}
            </div>
            {health.length === 0 ? (
              <p className="text-[11px] text-slate-500">Нажмите «Светофор» для проверки Telegram, Gemini, Antigravity, ChatGPT, Claude, Hugging Face, Perplexity и Discord.</p>
            ) : (
              <div className="grid grid-cols-2 gap-1.5">
                {health.map((item) => {
                  const color =
                    item.status === "GREEN" ? "text-rs-green border-rs-green/25" : item.status === "YELLOW" ? "text-rs-yellow border-rs-yellow/25" : "text-rs-red border-rs-red/25";
                  const dot = item.status === "GREEN" ? "bg-rs-green" : item.status === "YELLOW" ? "bg-rs-yellow" : "bg-rs-red";
                  return (
                    <div key={item.service} className={`flex items-center gap-1.5 rounded-xl border bg-rs-elevated/70 px-2 py-1.5 ${color}`}>
                      <span className={`h-2 w-2 shrink-0 rounded-full ${dot}`} />
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-[10px] font-semibold text-slate-100">{item.service}</p>
                        <p className="font-mono text-[9px]">{item.latency_ms >= 0 ? `${item.latency_ms} мс` : "недост."}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
            {claude && (
              <div className={`mt-1 rounded-lg px-2 py-1 text-[10px] ${claude.safe ? "bg-rs-green/10 text-rs-green" : "bg-rs-red/15 text-rs-red"}`}>
                Claude Safety: {claude.safe ? "узел безопасен" : claude.warning ?? "риск для аккаунта"}
              </div>
            )}
          </section>

          {audit && (
            <section className="rs-card space-y-1 text-[11px]">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold text-white">IP &amp; DNS Audit</h2>
                {audit.leak_status && (
                  <span
                    className={`rounded-full px-2 py-0.5 text-[9px] font-bold ${
                      audit.leak_status === "PROTECTED"
                        ? "bg-rs-green/15 text-rs-green"
                        : audit.leak_status === "LEAK"
                          ? "bg-rs-red/20 text-rs-red"
                          : "bg-rs-yellow/15 text-rs-yellow"
                    }`}
                  >
                    {audit.leak_status === "PROTECTED" ? "ЗАЩИЩЕНО" : audit.leak_status === "LEAK" ? "УТЕЧКА" : "ВНИМАНИЕ"}
                  </span>
                )}
              </div>
              {audit.leak_detail && <p className="text-[10px] text-slate-300">{audit.leak_detail}</p>}
              <p className="flex justify-between"><span className="text-slate-400">Direct IP</span><span className="font-mono">{audit.direct_ip ?? "—"}</span></p>
              <p className="flex justify-between">
                <span className="text-slate-400">Выход</span>
                <span className="font-mono">{audit.exit_ip ? `${audit.exit_ip.ip} (${audit.exit_ip.country ?? "?"})` : "—"}</span>
              </p>
              {audit.exit_ipv6 && (
                <p className="flex justify-between"><span className="text-slate-400">IPv6 выход</span><span className="font-mono text-[10px]">{audit.exit_ipv6}</span></p>
              )}
              <p className="flex justify-between"><span className="text-slate-400">DNS</span><span className="font-mono">{audit.dns_resolver ?? "—"}</span></p>
              {audit.error && <p className="text-[10px] text-rs-yellow">{audit.error}</p>}
            </section>
          )}
        </div>
      )}

      {/* TAB: SERVERS */}
      {tab === "servers" && (
        <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5">
          <section className="rs-card space-y-2 border-rs-accent/40">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-bold text-white">Умный подбор качественных серверов</h2>
              <label className="flex items-center gap-1 text-[10px] text-slate-300">
                <input type="checkbox" checked={dpiOnly} onChange={(e) => setDpiOnly(e.target.checked)} className="accent-sky-400" />
                DPI-стойкие
              </label>
            </div>
            <p className="text-[10px] text-slate-400">
              Реальный тест через <span className="font-mono text-slate-300">sing-box</span>: Hugging Face, Claude (без 403/Challenge), Telegram и YouTube. Свои релеи без Cloudflare: <span className="font-mono text-slate-300">scripts/deploy-independent-relay/</span> (Deno / VPS Reality / SSH).
            </p>
            <div className="flex flex-wrap gap-1">
              {catalog.subscriptions.map((sub) => {
                const active = selectedFeeds.includes(sub.id);
                return (
                  <button
                    key={sub.id}
                    type="button"
                    onClick={() =>
                      setSelectedFeeds((prev) =>
                        prev.includes(sub.id) ? prev.filter((id) => id !== sub.id) : [...prev, sub.id],
                      )
                    }
                    className={`rounded-md border px-2 py-0.5 text-[9px] font-medium transition ${
                      active ? "border-rs-accent/60 bg-rs-accent/20 text-sky-100" : "border-rs-border bg-rs-elevated text-slate-400"
                    }`}
                  >
                    {sub.name}
                  </button>
                );
              })}
            </div>
            <input
              value={customSubUrl}
              onChange={(e) => setCustomSubUrl(e.target.value)}
              placeholder="Своя https:// подписка (опционально)"
              className="rs-input text-[10px]"
            />
            <div className="flex gap-1.5">
              <button type="button" onClick={() => void runDiscover()} disabled={busy} className="rs-btn-primary flex-1">
                Найти и проверить
              </button>
              <button type="button" onClick={() => void runDeepVet()} disabled={busy || profile.custom_servers.length === 0} className="rs-btn">
                Тест HF/AI
              </button>
              <button type="button" onClick={() => void runPingAll()} disabled={busy} className="rs-btn">
                Пинг
              </button>
            </div>
            <div className="flex flex-wrap gap-1">
              <button
                type="button"
                onClick={() => void selectPreferred("auto")}
                className={`rounded-md px-2 py-0.5 text-[10px] ${!profile.preferred_server_tag || profile.preferred_server_tag === "auto" ? "bg-rs-accent text-slate-950 font-semibold" : "bg-rs-elevated text-slate-300"}`}
              >
                Авто (urltest)
              </button>
              <button
                type="button"
                onClick={() => void selectPreferred("warp-amnezia-out")}
                className={`rounded-md px-2 py-0.5 text-[10px] ${profile.preferred_server_tag === "warp-amnezia-out" ? "bg-rs-accent text-slate-950 font-semibold" : "bg-rs-elevated text-slate-300"}`}
              >
                WARP
              </button>
              <button
                type="button"
                onClick={() => void selectPreferred("cf-worker-vless-out")}
                className={`rounded-md px-2 py-0.5 text-[10px] ${profile.preferred_server_tag === "cf-worker-vless-out" ? "bg-rs-accent text-slate-950 font-semibold" : "bg-rs-elevated text-slate-300"}`}
              >
                Worker
              </button>
            </div>
          </section>

          <section className="rs-card space-y-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">Проверенные и свои серверы</h2>
              <span className="text-[10px] text-slate-400">{profile.custom_servers.length}</span>
            </div>
            {profile.custom_servers.length === 0 ? (
              <div className="space-y-1.5 rounded-xl border border-rs-accent/30 bg-rs-accent/10 p-2.5 text-[10px]">
                <p className="font-semibold text-sky-200">Быстрый старт в 1 клик</p>
                <p className="text-slate-300">
                  Нет сохранённых серверов. Нажмите «Найти и проверить» выше — RoadShield сам подберёт живые VLESS Reality (TCP/gRPC) и Hysteria2 узлы для Hugging Face, Claude, Telegram и YouTube.
                </p>
              </div>
            ) : (
              profile.custom_servers.map((node) => {
                const tag = customTag(node.id);
                const selected = profile.preferred_server_tag === tag;
                const ping = pings[tag];
                const lat = ping?.reachable ? ping.latency_ms : (node.last_latency_ms ?? -1);
                const score = node.quality_score ?? 0;
                const tier = tierForScore(score);
                return (
                  <div
                    key={node.id}
                    className={`space-y-1 rounded-xl border px-2 py-1.5 ${
                      selected ? "border-rs-accent bg-rs-accent/10" : "border-rs-border/60 bg-rs-elevated/60"
                    }`}
                  >
                    <div className="flex items-center gap-1.5">
                      <span className={`rounded px-1.5 py-0.5 text-[9px] font-bold ${tierStyle(tier)}`}>{tier}</span>
                      <span className="rounded bg-blue-500/20 px-1.5 py-0.5 text-[8px] font-bold text-blue-300">
                        {node.grpc_service_name ? "REALITY gRPC" : node.http_upgrade ? "HTTPUPGRADE" : protocolBadge(node.protocol)}
                      </span>
                      {node.region && <span className="text-[9px] font-semibold text-slate-400">{node.region}</span>}
                      <p className="min-w-0 flex-1 truncate text-[11px] font-semibold">{node.name}</p>
                      {lat >= 0 && (
                        <span className={`font-mono text-[10px] ${lat < 180 ? "text-rs-green" : lat < 400 ? "text-rs-yellow" : "text-rs-red"}`}>
                          {lat}мс
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5">
                      <p className="min-w-0 flex-1 truncate font-mono text-[9px] text-slate-400">{node.server}:{node.port}</p>
                      {node.verified_hf && <span className="rounded bg-rs-green/15 px-1 text-[8px] font-bold text-rs-green">HF</span>}
                      {node.verified_claude && <span className="rounded bg-rs-green/15 px-1 text-[8px] font-bold text-rs-green">Claude</span>}
                      {node.verified_telegram && <span className="rounded bg-rs-green/15 px-1 text-[8px] font-bold text-rs-green">TG</span>}
                      {node.verified_youtube && <span className="rounded bg-rs-green/15 px-1 text-[8px] font-bold text-rs-green">YT</span>}
                      <button
                        type="button"
                        onClick={() => void togglePin(node.id)}
                        disabled={busy}
                        className={`rounded px-1 py-0.5 text-[10px] transition ${
                          node.pinned ? "bg-rs-yellow/25 text-rs-yellow" : "bg-slate-700/50 text-slate-400 hover:text-rs-yellow"
                        }`}
                        title={node.pinned ? "Открепить узел" : "Закрепить (не удалится при автообновлении)"}
                      >
                        {node.pinned ? "★" : "☆"}
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard?.writeText(buildShareUri(node));
                          setMessage(`URI скопирован: ${node.name}`);
                        }}
                        className="rounded bg-slate-700/70 px-1 py-0.5 text-[8px] text-slate-200 hover:bg-slate-600"
                        title="Скопировать URI"
                      >
                        URI
                      </button>
                      <button
                        type="button"
                        onClick={() => void selectPreferred(tag)}
                        disabled={busy}
                        className={`rounded px-2 py-0.5 text-[9px] font-semibold transition ${
                          selected || clashProxies.primary_now === tag
                            ? "bg-rs-green text-slate-950"
                            : "bg-rs-accent/20 text-sky-200 hover:bg-rs-accent/35"
                        }`}
                      >
                        {selected || clashProxies.primary_now === tag ? "Активен" : "Выбрать"}
                      </button>
                      <button type="button" onClick={() => void removeServer(node.id)} className="text-[11px] text-rs-red" title="Удалить">✕</button>
                    </div>
                  </div>
                );
              })
            )}
          </section>

          <section className="rs-card space-y-2">
            <h2 className="text-xs font-semibold text-white">Добавить личный узел / импорт URI</h2>
            <textarea
              value={uriInput}
              onChange={(e) => setUriInput(e.target.value)}
              rows={2}
              placeholder="vless:// (Reality TCP/gRPC, WS, httpupgrade), hy2://, tuic://, trojan://, ss://, wg://, socks5://, ssh://"
              className="rs-input font-mono text-[10px]"
            />
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard
                    ?.readText()
                    .then((txt) => {
                      const clean = txt.trim();
                      if (!clean) {
                        setMessage("Буфер обмена пуст");
                        return;
                      }
                      setUriInput(clean);
                      void importUris(clean);
                    })
                    .catch(() => setMessage("Нет доступа к буферу обмена"));
                }}
                disabled={busy}
                className="rs-btn flex-1"
              >
                Вставить из буфера
              </button>
              <button type="button" onClick={() => void importUris()} disabled={busy || !uriInput.trim()} className="rs-btn-primary flex-1">
                Импортировать
              </button>
            </div>
          </section>

          <section className="rs-card space-y-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">WARP и Cloudflare Worker релеи (резерв)</h2>
              <button type="button" onClick={() => setShowWorkerDrawer((v) => !v)} className="text-[10px] text-rs-accent">
                {showWorkerDrawer ? "Скрыть" : "Показать"}
              </button>
            </div>
            {showWorkerDrawer && (
              <div className="space-y-2 pt-1">
                <div className="flex gap-1.5">
                  <button type="button" onClick={() => void runEdgeScan()} disabled={busy} className="rs-btn flex-1">Edge IP</button>
                  <button type="button" onClick={() => void runScan()} disabled={busy} className="rs-btn flex-1">WARP UDP</button>
                </div>
                {edgePings.length > 0 && (
                  <div className="flex flex-wrap gap-1 text-[10px]">
                    {edgePings.slice(0, 4).map((e) => (
                      <span key={e.tag} className={`rounded px-1.5 py-0.5 font-mono ${e.reachable ? "bg-rs-green/15 text-rs-green" : "bg-rs-red/15 text-rs-red"}`}>
                        {e.tag}: {e.reachable ? `${e.latency_ms}мс` : "×"}
                      </span>
                    ))}
                  </div>
                )}
                {scan && (
                  <div className="text-[10px] text-slate-400">
                    WARP scan: {scan.probed} проверено, {scan.endpoints.length} найдено ({scan.duration_ms} мс)
                  </div>
                )}
                <div className="space-y-1">
                  {catalog.relays.map((relay) => {
                    const enabled = profile.extra_worker_relays.includes(relay.id);
                    return (
                      <div key={relay.id} className="flex items-center gap-2 rounded-xl border border-rs-border/60 bg-rs-elevated/60 px-2 py-1">
                        <span className="rounded bg-rs-accent/15 px-1.5 py-0.5 text-[9px] font-bold text-rs-accent">{relay.region}</span>
                        <p className="min-w-0 flex-1 truncate text-[10px] font-medium text-slate-100">{relay.name}</p>
                        <input type="checkbox" checked={enabled} onChange={() => void toggleRelay(relay)} className="accent-sky-400" />
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB: ROUTES */}
      {tab === "routes" && (
        <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5 text-[11px]">
          <section className="rs-card space-y-1.5">
            <h2 className="text-xs font-semibold text-white">Каналы по сервисам</h2>
            <label className="flex items-center justify-between gap-2">
              <span className="text-slate-300">Telegram</span>
              <select value={profile.telegram_channel} onChange={(e) => setField("telegram_channel", e.target.value)} className="rs-input w-44">
                <option value="warp-amnezia-out">WARP + AmneziaWG</option>
                <option value="cf-worker-vless-out">Cloudflare Worker</option>
                <option value="primary-auto-out">Авто</option>
              </select>
            </label>
            <label className="flex items-center justify-between gap-2">
              <span className="text-slate-300">Claude</span>
              <select value={profile.claude_channel} onChange={(e) => setField("claude_channel", e.target.value)} className="rs-input w-44">
                <option value="cf-worker-vless-out">Cloudflare Worker</option>
                <option value="warp-amnezia-out">WARP + AmneziaWG</option>
              </select>
            </label>
            <label className="flex items-center justify-between gap-2">
              <span className="text-slate-300">ChatGPT / Gemini</span>
              <select value={profile.ai_general_channel} onChange={(e) => setField("ai_general_channel", e.target.value)} className="rs-input w-44">
                <option value="primary-auto-out">Авто</option>
                <option value="warp-amnezia-out">WARP + AmneziaWG</option>
                <option value="cf-worker-vless-out">Cloudflare Worker</option>
              </select>
            </label>
            <label className="flex items-center justify-between gap-2">
              <span className="text-slate-300">Hugging Face</span>
              <select value={profile.huggingface_channel} onChange={(e) => setField("huggingface_channel", e.target.value)} className="rs-input w-44">
                <option value="primary-auto-out">Авто (быстрый узел)</option>
                <option value="warp-amnezia-out">WARP + AmneziaWG</option>
                <option value="cf-worker-vless-out">Cloudflare Worker</option>
                <option value="direct-out">Напрямую</option>
              </select>
            </label>
            <label className="flex items-center justify-between gap-2">
              <span className="text-slate-300">YouTube (без Worker)</span>
              <select value={profile.youtube_channel} onChange={(e) => setField("youtube_channel", e.target.value)} className="rs-input w-44">
                <option value="warp-amnezia-out">WARP + AmneziaWG</option>
                <option value="direct-out">Напрямую</option>
              </select>
            </label>
            <div className="flex gap-3 pt-1">
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={profile.ai_guard_openai} onChange={(e) => setField("ai_guard_openai", e.target.checked)} className="accent-sky-400" /> AI Guard OpenAI</label>
              <label className="flex items-center gap-1.5"><input type="checkbox" checked={profile.ai_guard_gemini} onChange={(e) => setField("ai_guard_gemini", e.target.checked)} className="accent-sky-400" /> Gemini</label>
            </div>
            <div className="space-y-1 rounded-xl border border-rs-border bg-slate-950/40 p-2">
              <p className="text-[10px] font-semibold text-slate-200">Пакеты сервисов в обход (Максимум)</p>
              <label className="flex items-center justify-between text-[10px] text-slate-300">
                <span>AI-инструменты (Perplexity, Grok, Cursor, DeepSeek, Midjourney)</span>
                <input type="checkbox" checked={profile.bypass_ai_extended} onChange={(e) => setField("bypass_ai_extended", e.target.checked)} className="accent-sky-400" />
              </label>
              <label className="flex items-center justify-between text-[10px] text-slate-300">
                <span>Разработка и облака (GitHub, JetBrains, Docker, Vercel, AWS)</span>
                <input type="checkbox" checked={profile.bypass_dev_cloud} onChange={(e) => setField("bypass_dev_cloud", e.target.checked)} className="accent-sky-400" />
              </label>
              <label className="flex items-center justify-between text-[10px] text-slate-300">
                <span>Работа и дизайн (Notion, Figma, Slack, Canva, Proton)</span>
                <input type="checkbox" checked={profile.bypass_productivity} onChange={(e) => setField("bypass_productivity", e.target.checked)} className="accent-sky-400" />
              </label>
              <label className="flex items-center justify-between text-[10px] text-slate-300">
                <span>Соцсети и звонки (Discord, Instagram, X, WhatsApp, LinkedIn)</span>
                <input type="checkbox" checked={profile.bypass_social_comm} onChange={(e) => setField("bypass_social_comm", e.target.checked)} className="accent-sky-400" />
              </label>
              <label className="flex items-center justify-between text-[10px] text-slate-300">
                <span>Медиа и поездки (Spotify, Netflix, Booking, без Worker)</span>
                <input type="checkbox" checked={profile.bypass_media_travel} onChange={(e) => setField("bypass_media_travel", e.target.checked)} className="accent-sky-400" />
              </label>
            </div>
            <button type="button" onClick={() => void saveProfile()} disabled={busy} className="rs-btn-primary w-full">
              Сохранить маршруты
            </button>
          </section>

          <section className="rs-card space-y-1.5">
            <h2 className="text-xs font-semibold text-white">Домены и процессы Windows</h2>
            <div className="flex gap-1">
              <input value={newDomain} onChange={(e) => setNewDomain(e.target.value)} placeholder="api.example.com" className="rs-input flex-1" />
              <select value={newDomainRoute} onChange={(e) => setNewDomainRoute(e.target.value as "PROXY" | "DIRECT")} className="rs-input w-24">
                <option value="PROXY">Туннель</option>
                <option value="DIRECT">Прямо</option>
              </select>
              <button type="button" onClick={() => void addDomain(newDomain, newDomainRoute)} disabled={!newDomain.trim() || busy} className="rs-btn-primary">+</button>
            </div>
            <input value={profile.custom_proxy_domains} onChange={(e) => setField("custom_proxy_domains", e.target.value)} placeholder="Домены в туннель (через запятую)" className="rs-input" />
            <input value={profile.custom_direct_domains} onChange={(e) => setField("custom_direct_domains", e.target.value)} placeholder="Домены напрямую (через запятую)" className="rs-input" />
            <input value={profile.process_proxy} onChange={(e) => setField("process_proxy", e.target.value)} placeholder="Процессы .exe в туннель" className="rs-input" />
            <input value={profile.process_direct} onChange={(e) => setField("process_direct", e.target.value)} placeholder="Процессы .exe напрямую" className="rs-input" />
            <div className="flex flex-wrap gap-1 pt-0.5">
              <button type="button" onClick={() => void openProcessPicker()} disabled={busy} className="rs-btn text-[10px]">
                Выбрать из запущенных .exe
              </button>
              <button type="button" onClick={() => addProcessToField("process_proxy", "Antigravity.exe")} className="rs-btn text-[10px]">+ Antigravity</button>
              <button type="button" onClick={() => addProcessToField("process_proxy", "Telegram.exe")} className="rs-btn text-[10px]">+ Telegram</button>
              <button type="button" onClick={() => addProcessToField("process_direct", "chrome.exe")} className="rs-btn text-[10px]">Direct Chrome</button>
            </div>
            {showProcesses && (
              <div className="space-y-1 rounded-xl border border-rs-border bg-slate-950/60 p-2">
                <div className="flex gap-1">
                  <input value={procFilter} onChange={(e) => setProcFilter(e.target.value)} placeholder="Фильтр процесса..." className="rs-input flex-1 text-[10px]" />
                  <button type="button" onClick={() => setShowProcesses(false)} className="rs-btn text-[10px]">✕</button>
                </div>
                <div className="max-h-36 space-y-1 overflow-y-auto">
                  {runningProcesses
                    .filter((exe) => exe.toLowerCase().includes(procFilter.trim().toLowerCase()))
                    .map((exe) => (
                      <div key={exe} className="flex items-center gap-1 text-[10px]">
                        <span className="min-w-0 flex-1 truncate font-mono text-slate-200">{exe}</span>
                        <button type="button" onClick={() => addProcessToField("process_proxy", exe)} className="rounded bg-rs-accent/20 px-1.5 py-0.5 text-[9px] text-rs-accent">VPN</button>
                        <button type="button" onClick={() => addProcessToField("process_direct", exe)} className="rounded bg-slate-700/70 px-1.5 py-0.5 text-[9px] text-slate-200">Direct</button>
                      </div>
                    ))}
                </div>
              </div>
            )}
          </section>

          <section className="rs-card space-y-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">Что не открылось? (Сниффер)</h2>
              <button type="button" onClick={() => void runSniffer()} disabled={busy} className="rs-btn">Обновить</button>
            </div>
            {sniffer.length === 0 ? (
              <p className="text-[10px] text-slate-500">Подключитесь и нажмите «Обновить».</p>
            ) : (
              <div className="max-h-40 space-y-1 overflow-y-auto">
                {sniffer.map((item) => (
                  <div key={item.host} className="flex items-center gap-1.5 text-[10px]">
                    <span className="flex-1 truncate font-mono">{item.host}</span>
                    <span className={item.route === "Proxy" ? "text-rs-green" : item.route === "Blocked" ? "text-rs-red" : "text-slate-400"}>{item.route}</span>
                    <button type="button" onClick={() => void addDomain(item.host, "PROXY")} className="rounded bg-rs-accent/20 px-1.5 py-0.5 text-[9px] text-rs-accent">
                      + Туннель
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="rs-card space-y-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">Базы правил (.srs)</h2>
              <button type="button" onClick={() => void runSrs()} disabled={busy} className="rs-btn">Обновить .srs</button>
            </div>
            {srs && (
              <p className="text-[10px] text-slate-400">
                OK: {srs.updated_tags.join(", ") || "—"} | Ошибки: {srs.failed_tags.join(", ") || "—"}
              </p>
            )}
          </section>
        </div>
      )}

      {/* TAB: SETTINGS */}
      {tab === "settings" && (
        <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5 text-[11px]">
          <section className="rs-card space-y-1.5">
            <div className="flex gap-1.5">
              <button type="button" onClick={() => void saveProfile()} disabled={busy} className="rs-btn-primary flex-1">Сохранить (DPAPI)</button>
              <button type="button" onClick={() => void loadProfile()} disabled={busy} className="rs-btn flex-1">Загрузить</button>
              <button type="button" onClick={() => setShowSecrets((v) => !v)} className="rs-btn">{showSecrets ? "🙈" : "👁"}</button>
            </div>
            <p className={`text-[10px] ${profileSaved ? "text-rs-green" : "text-rs-yellow"}`}>
              {profileSaved ? "Профиль сохранён (DPAPI)" : "Профиль не сохранён — заполните Worker, WARP или свой сервер"}
            </p>
          </section>

          <section className="rs-card space-y-1.5">
            <h2 className="text-xs font-semibold text-white">Cloudflare Worker</h2>
            <input value={profile.worker_domain} onChange={(e) => setField("worker_domain", e.target.value)} placeholder="Worker domain (SNI/Host)" className="rs-input" />
            <input value={profile.worker_server} onChange={(e) => setField("worker_server", e.target.value)} placeholder="Edge IP (103.31.4.1)" className="rs-input" />
            <input type={showSecrets ? "text" : "password"} value={profile.worker_uuid} onChange={(e) => setField("worker_uuid", e.target.value)} placeholder="Worker UUID" className="rs-input font-mono" />
            <input value={profile.proxy_ip} onChange={(e) => setField("proxy_ip", e.target.value)} placeholder="Основной ProxyIP" className="rs-input" />
          </section>

          <section className="rs-card space-y-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">WARP + AmneziaWG</h2>
              <button type="button" onClick={() => void runPreset()} className="rs-btn py-0.5 text-[10px]">Пресет</button>
            </div>
            <input type={showSecrets ? "text" : "password"} value={profile.warp_private_key} onChange={(e) => setField("warp_private_key", e.target.value)} placeholder="WARP private key" className="rs-input font-mono" />
            <input value={profile.warp_ipv6} onChange={(e) => setField("warp_ipv6", e.target.value)} placeholder="WARP IPv6" className="rs-input font-mono" />
            <div className="flex gap-1">
              <input value={profile.warp_server} onChange={(e) => setField("warp_server", e.target.value)} placeholder="Endpoint" className="rs-input flex-1" />
              <input type="number" value={profile.warp_port} onChange={(e) => setField("warp_port", Number(e.target.value))} className="rs-input w-20" />
            </div>
            {preset && <p className="text-[10px] text-slate-400">jc={preset.jc}, jmin={preset.jmin}, jmax={preset.jmax}</p>}
          </section>

          <section className="rs-card space-y-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">Smart DNS (альтернативы Cloudflare)</h2>
              <button type="button" onClick={() => void runDnsProbe()} disabled={busy} className="rs-btn py-0.5 text-[10px]">
                Пинг DNS
              </button>
            </div>
            <div className="flex flex-wrap gap-1">
              {catalog.smart_dns.map((dns) => {
                const active = profile.smart_dns_host.toLowerCase() === dns.host.toLowerCase();
                const ping = smartDnsPings[dns.host];
                return (
                  <button
                    key={dns.host}
                    type="button"
                    disabled={busy}
                    onClick={() => void selectSmartDns(dns.host)}
                    title={dns.description}
                    className={`rounded border px-2 py-0.5 text-[9px] transition ${
                      active
                        ? "border-rs-accent bg-rs-accent text-slate-950 font-semibold"
                        : "border-rs-border bg-rs-elevated text-slate-300 hover:border-rs-accent/50"
                    }`}
                  >
                    {dns.title}
                    {ping ? (ping.reachable ? ` • ${ping.latency_ms}мс` : " • ×") : ""}
                  </button>
                );
              })}
            </div>
            {(() => {
              const currentDns = catalog.smart_dns.find((d) => d.host.toLowerCase() === profile.smart_dns_host.toLowerCase());
              return currentDns ? <p className="text-[9px] text-slate-400">{currentDns.description}</p> : null;
            })()}
            <div className="flex gap-1">
              <input value={profile.smart_dns_host} onChange={(e) => setField("smart_dns_host", e.target.value)} placeholder="Свой DoH/DoT/DoQ (https://, tls://, quic://)" className="rs-input flex-1" />
              <button type="button" onClick={() => void selectSmartDns(profile.smart_dns_host)} disabled={busy} className="rs-btn-primary">
                Применить
              </button>
            </div>
            <label className="flex items-center justify-between gap-2 pt-0.5 text-[10px] text-slate-300">
              <span>Резервный DNS (Fallback)</span>
              <input
                value={profile.fallback_dns_host}
                onChange={(e) => setField("fallback_dns_host", e.target.value)}
                placeholder="freedns.controld.com"
                className="rs-input w-44 text-[10px]"
              />
            </label>
            <input type={showSecrets ? "text" : "password"} value={profile.clash_secret} onChange={(e) => setField("clash_secret", e.target.value)} placeholder="Clash API secret" className="rs-input font-mono" />
            <div className="flex gap-1">
              <input value={profile.hotspot_user} onChange={(e) => setField("hotspot_user", e.target.value)} placeholder="Proxy user" className="rs-input" />
              <input type={showSecrets ? "text" : "password"} value={profile.hotspot_password} onChange={(e) => setField("hotspot_password", e.target.value)} placeholder="Proxy pass" className="rs-input" />
            </div>
            <div className="flex flex-wrap gap-1 pt-1">
              <button type="button" onClick={() => void run("Прокси", async () => setMessage(await invoke<string>("set_system_proxy", { mode: "Pac" })))} className="rs-btn">PAC</button>
              <button type="button" onClick={() => void run("Прокси", async () => setMessage(await invoke<string>("set_system_proxy", { mode: "Full" })))} className="rs-btn">Full</button>
              <button type="button" onClick={() => void run("Прокси", async () => setMessage(await invoke<string>("set_system_proxy", { mode: "EnvOnly" })))} className="rs-btn">Env</button>
              <button type="button" onClick={() => void run("Прокси", async () => setMessage(await invoke<string>("clear_system_proxy")))} className="rs-btn">Выкл</button>
              <button type="button" onClick={() => { void navigator.clipboard?.writeText("http://127.0.0.1:10809/proxy.pac"); setMessage("PAC URL скопирован"); }} className="rs-btn">Коп. PAC</button>
              <button
                type="button"
                onClick={() =>
                  void run("Команда Windows", async () => {
                    const cmd = await invoke<string>("get_windows_proxy_command", {
                      phoneIp: "127.0.0.1",
                      proxyPort: status.mixed_port ?? 10808,
                      pacPort: 10809,
                      user: profile.hotspot_user,
                      pass: profile.hotspot_password,
                    });
                    void navigator.clipboard?.writeText(cmd);
                    setMessage("Команда PowerShell скопирована");
                  })
                }
                className="rs-btn"
              >
                Коп. PS
              </button>
            </div>
            <label className="flex items-center justify-between pt-1 text-[10px] text-slate-300">
              <span>Автозапуск с Windows</span>
              <input
                type="checkbox"
                checked={autostart}
                onChange={(e) => {
                  const next = e.target.checked;
                  void run("Автозапуск", async () => {
                    setMessage(await invoke<string>("set_autostart_enabled", { enabled: next }));
                    setAutostart(next);
                  });
                }}
                className="accent-sky-400"
              />
            </label>
            <div className="space-y-1.5 rounded-xl border border-rs-border bg-slate-950/40 p-2 pt-1.5">
              <p className="text-[10px] font-semibold text-slate-200">Автопилот, обфускация и обновления (v1.5.0)</p>
              <label className="flex items-center justify-between text-[10px] text-slate-300">
                <span>Watchdog (автопереключение при деградации)</span>
                <input type="checkbox" checked={profile.watchdog_enabled} onChange={(e) => setField("watchdog_enabled", e.target.checked)} className="accent-sky-400" />
              </label>
              <label className="flex items-center justify-between text-[10px] text-slate-300">
                <span>TLS Fragment (анти-ТСПУ для WS/Worker/Trojan)</span>
                <input type="checkbox" checked={profile.tls_fragment_enabled} onChange={(e) => setField("tls_fragment_enabled", e.target.checked)} className="accent-sky-400" />
              </label>
              <label className="flex items-center justify-between text-[10px] text-slate-300">
                <span>Автообновление подписок</span>
                <select
                  value={profile.auto_refresh_hours}
                  onChange={(e) => setField("auto_refresh_hours", Number(e.target.value))}
                  className="rs-input w-24 py-0.5 text-[10px]"
                >
                  <option value={0}>Выкл</option>
                  <option value={6}>6 ч</option>
                  <option value={12}>12 ч</option>
                  <option value={24}>24 ч</option>
                </select>
              </label>
              <div className="flex gap-1.5 pt-0.5">
                <button type="button" disabled={busy} onClick={() => void checkDesktopUpdate()} className="rs-btn flex-1 text-[10px]">
                  Проверить обновление
                </button>
                {desktopUpdate?.available && desktopUpdate.manifest && (
                  <button type="button" disabled={busy} onClick={() => void installDesktopUpdate()} className="rs-btn-primary flex-1 text-[10px]">
                    Установить v{desktopUpdate.manifest.version}
                  </button>
                )}
              </div>
              {watchdog?.events && watchdog.events.length > 0 && (
                <p className="truncate font-mono text-[9px] text-slate-400">
                  Последнее событие: {watchdog.events[watchdog.events.length - 1]}
                </p>
              )}
            </div>
          </section>

          <section className="rs-card space-y-1.5">
            <h2 className="text-xs font-semibold text-white">Безопасность и синхронизация</h2>
            <div className="flex flex-wrap gap-1">
              <button type="button" onClick={() => void run("Hello", async () => setMessage((await invoke<boolean>("verify_windows_hello")) ? "Hello OK" : "Отменено"))} className="rs-btn">Проверить Hello</button>
              <button
                type="button"
                onClick={() => void run("Hello", async () => { setMessage(await invoke<string>(helloLock ? "disable_hello_lock" : "enable_hello_lock")); setHelloLock(!helloLock); })}
                className="rs-btn"
              >
                {helloLock ? "Снять Hello-лок" : "Вкл. Hello-лок"}
              </button>
            </div>
            <div className="flex gap-1">
              <input value={peerHost} onChange={(e) => setPeerHost(e.target.value)} placeholder="IP телефона" className="rs-input flex-1" />
              <input type={showPin ? "text" : "password"} value={syncPin} onChange={(e) => setSyncPin(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="PIN" className="rs-input w-20 font-mono" />
              <button type="button" onClick={() => setShowPin((v) => !v)} className="rs-btn">{showPin ? "🙈" : "👁"}</button>
              <button type="button" onClick={() => void run("PIN", async () => setSyncPin(await invoke<string>("generate_sync_pin")))} className="rs-btn">PIN</button>
            </div>
            <div className="flex flex-wrap gap-1">
              <button type="button" onClick={() => void run("mDNS", async () => setPeers(await invoke("discover_sync_peers", { timeoutMs: 5000 })))} className="rs-btn">Поиск</button>
              <button type="button" onClick={() => void run("Sync Server", async () => { const r = await invoke("sync_as_server", { timeoutSecs: 60, pin: syncPin }); setSyncResult(JSON.stringify(r)); })} className="rs-btn">Ждать тел.</button>
              <button type="button" onClick={() => void run("Sync Client", async () => { const r = await invoke("sync_as_client", { host: peerHost, pin: syncPin }); setSyncResult(JSON.stringify(r)); })} className="rs-btn">К ПК</button>
              <button type="button" onClick={() => setShowSyncQr((v) => !v)} disabled={syncPin.length !== 6} className="rs-btn">QR</button>
              <button type="button" onClick={() => { if (window.confirm("Забыть устройство?")) void run("Забыть", async () => setMessage(await invoke<string>("forget_sync_peer"))); }} className="rs-btn text-rs-red">Забыть</button>
            </div>
            {syncQrSvg && (
              <div className="flex flex-col items-center gap-1 rounded-xl bg-white p-2">
                <img
                  src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(syncQrSvg)}`}
                  alt="QR сопряжения"
                  className="h-36 w-36"
                />
                <p className="text-[9px] font-medium text-slate-800">Отсканируйте камерой телефона</p>
              </div>
            )}
            {peers.map((peer) => (
              <button key={peer.fullname} type="button" onClick={() => setPeerHost(peer.addresses[0] ?? peerHost)} className="rs-btn w-full text-left text-[10px]">
                {peer.fullname} ({peer.addresses.join(", ")})
              </button>
            ))}
            {syncResult && <p className="truncate font-mono text-[9px] text-slate-400">{syncResult}</p>}
            <div className="flex gap-1 pt-1">
              <input type="password" value={backupPassword} onChange={(e) => setBackupPassword(e.target.value)} placeholder="Пароль .rshield" className="rs-input flex-1" />
              <button type="button" onClick={() => void run("Экспорт", async () => setBackupBlob(await invoke<string>("create_rshield_backup", { payloadJson: backupPayload || JSON.stringify(buildPayload(profile)), password: backupPassword })))} className="rs-btn">Экспорт</button>
              <button type="button" onClick={() => void run("Импорт", async () => setBackupPayload(await invoke<string>("open_rshield_backup", { containerB64: backupBlob, password: backupPassword })))} className="rs-btn">Импорт</button>
            </div>
            {(backupBlob || backupPayload) && (
              <textarea value={backupBlob} onChange={(e) => setBackupBlob(e.target.value)} rows={2} placeholder="base64 .rshield" className="rs-input font-mono text-[9px]" />
            )}
          </section>

          <section className="rs-card space-y-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-white">Логи ядра и карантин</h2>
              <div className="flex gap-1">
                <button type="button" onClick={() => void refreshLogs()} className="rs-btn py-0.5 text-[10px]">Логи</button>
                <button type="button" onClick={() => void run("Карантин", async () => { setMessage(await invoke<string>("clear_quarantine")); setQuarantine([]); })} className="rs-btn py-0.5 text-[10px]">Сброс ({quarantine.length})</button>
              </div>
            </div>
            {netProfiles.length > 0 && (
              <p className="text-[10px] text-slate-400">
                Сетей в памяти: {netProfiles.length}{" "}
                <button type="button" onClick={() => void run("Сети", async () => { await invoke("clear_network_profiles"); setNetProfiles([]); })} className="underline">очистить</button>
              </p>
            )}
            {showLogs && (
              <div className="space-y-1">
                <pre className="max-h-36 overflow-auto rounded-lg bg-slate-950/70 p-2 font-mono text-[9px] text-slate-300">
                  {coreLogs.length > 0 ? coreLogs.join("\n") : "Логов пока нет"}
                </pre>
                <button
                  type="button"
                  onClick={() => { void navigator.clipboard?.writeText(coreLogs.join("\n")); setMessage("Логи скопированы"); }}
                  className="rs-btn w-full"
                >
                  Копировать логи
                </button>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
