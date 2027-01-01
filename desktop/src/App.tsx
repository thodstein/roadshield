import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { HomeTab } from "./components/HomeTab";
import { MeshTab } from "./components/MeshTab";
import { OnboardingModal } from "./components/OnboardingModal";
import { PrivateRelayWizardModal } from "./components/PrivateRelayWizardModal";
import { RoutesTab } from "./components/RoutesTab";
import { ServersTab } from "./components/ServersTab";
import { SettingsTab } from "./components/SettingsTab";
import { ToastStack } from "./components/ToastStack";
import { BottomNav, PAGE_META, SidebarNav } from "./components/Nav";
import { Icon } from "./components/icons";
import { StatusDot, cx } from "./components/ui";
import {
  initialProfile,
  initialStatus,
  type AuditResult,
  type ClashProxyState,
  type ClaudeSafety,
  type CleanCatalog,
  type CustomServerNode,
  type DailyTraffic,
  type DesktopUpdateInfo,
  type HealthItem,
  type LiveConnection,
  type MasqueStatus,
  type MeshOverview,
  type MeshSettings,
  type NetworkProfile,
  type Preset,
  type ProfileForm,
  type QuarantineEntry,
  type QuickProbeResult,
  type RelayPreset,
  type ScanResult,
  type ServerPing,
  type SpeedPoint,
  type SpeedtestResult,
  type SrsResult,
  type ToastItem,
  type TunnelStatus,
  type UiAccent,
  type UiTheme,
  type WatchdogStatus,
} from "./types";
import { buildProfilePayload, customTag, formatTimer, parseProfileJson } from "./utils";

const ONBOARDING_KEY = "roadshield_onboarding_v160_done";
const THEME_KEY = "roadshield_theme";
const ACCENT_KEY = "roadshield_accent";

export default function App() {
  const [tab, setTab] = useState<"home" | "servers" | "routes" | "mesh" | "settings">("home");
  const [profile, setProfile] = useState<ProfileForm>(initialProfile);
  const [profileSaved, setProfileSaved] = useState(false);
  const [status, setStatus] = useState<TunnelStatus>(initialStatus);
  const [serviceOnline, setServiceOnline] = useState(false);
  const [busy, setBusy] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastIdRef = useRef(1);

  const [theme, setTheme] = useState<UiTheme>(() =>
    localStorage.getItem(THEME_KEY) === "light" ? "light" : "dark",
  );
  const [accent, setAccent] = useState<UiAccent>(() => {
    const raw = localStorage.getItem(ACCENT_KEY);
    return raw === "emerald" || raw === "violet" || raw === "amber" ? raw : "sky";
  });
  const [showOnboarding, setShowOnboarding] = useState(false);

  const [health, setHealth] = useState<HealthItem[]>([]);
  const [claude, setClaude] = useState<ClaudeSafety | null>(null);
  const [audit, setAudit] = useState<AuditResult | null>(null);
  const [connections, setConnections] = useState<LiveConnection[]>([]);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [edgePings, setEdgePings] = useState<ServerPing[]>([]);
  const [pings, setPings] = useState<Record<string, ServerPing>>({});
  const [catalog, setCatalog] = useState<CleanCatalog>({ relays: [], edge_ips: [], smart_dns: [], subscriptions: [] });
  const [selectedFeeds, setSelectedFeeds] = useState<string[]>([]);
  const feedsInitializedRef = useRef(false);
  const [customSubUrl, setCustomSubUrl] = useState("");
  const [dpiOnly, setDpiOnly] = useState(true);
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
  const [clashProxies, setClashProxies] = useState<ClashProxyState>({});
  const [autostart, setAutostart] = useState(false);
  const [speedUp, setSpeedUp] = useState(0);
  const [speedDown, setSpeedDown] = useState(0);
  const [speedHistory, setSpeedHistory] = useState<SpeedPoint[]>([]);
  const [activeConns, setActiveConns] = useState(0);
  const lastStatsRef = useRef<{ up: number; down: number; ts: number } | null>(null);
  const [showProcesses, setShowProcesses] = useState(false);
  const [runningProcesses, setRunningProcesses] = useState<string[]>([]);
  const [procFilter, setProcFilter] = useState("");
  const [smartDnsPings, setSmartDnsPings] = useState<Record<string, ServerPing>>({});
  const [showSyncQr, setShowSyncQr] = useState(false);
  const [watchdog, setWatchdog] = useState<WatchdogStatus | null>(null);
  const [desktopUpdate, setDesktopUpdate] = useState<DesktopUpdateInfo | null>(null);
  const [showRelayWizard, setShowRelayWizard] = useState(false);
  const [killSwitchActive, setKillSwitchActive] = useState(false);
  const [masqueStatus, setMasqueStatus] = useState<MasqueStatus>({
    enabled: false,
    registered: false,
    running: false,
    port: 0,
    last_error: null,
  });
  const [trafficStats, setTrafficStats] = useState<DailyTraffic[]>([]);
  const [speedtest, setSpeedtest] = useState<SpeedtestResult | null>(null);
  const [quickProbe, setQuickProbe] = useState<QuickProbeResult | null>(null);
  const [probing, setProbing] = useState(false);
  const [meshOverview, setMeshOverview] = useState<MeshOverview | null>(null);
  const wasRunningRef = useRef(false);

  const pushToast = useCallback((text: string, kind: ToastItem["kind"] = "info") => {
    const clean = text.trim();
    if (!clean) return;
    const id = toastIdRef.current++;
    setToasts((prev) => [...prev.slice(-3), { id, text: clean, kind }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, kind === "error" ? 6000 : 3800);
  }, []);

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_KEY, theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.dataset.accent = accent;
    localStorage.setItem(ACCENT_KEY, accent);
  }, [accent]);

  const loadMeshOverview = useCallback(async () => {
    try {
      setMeshOverview(await invoke<MeshOverview>("get_mesh_overview"));
    } catch {
      setMeshOverview(null);
    }
  }, []);

  const refresh = useCallback(async () => {
    try {
      const [st, configured, hLock] = await Promise.all([
        invoke<TunnelStatus>("get_status"),
        invoke<boolean>("profile_configured"),
        invoke<boolean>("hello_lock_state"),
      ]);
      setStatus(st);
      setProfileSaved(configured);
      setHelloLock(hLock);
      void invoke<WatchdogStatus>("get_watchdog_status").then(setWatchdog).catch(() => {});
      void invoke<boolean>("get_kill_switch_status").then(setKillSwitchActive).catch(() => {});
      void invoke<MasqueStatus>("masque_status").then(setMasqueStatus).catch(() => {});
      void invoke<DailyTraffic[]>("get_traffic_stats").then(setTrafficStats).catch(() => {});
      void loadMeshOverview();
      try {
        await invoke<string>("ping_service");
        setServiceOnline(true);
      } catch {
        setServiceOnline(false);
      }
    } catch (err) {
      pushToast(`Нет связи с ядром Tauri: ${String(err)}`, "error");
    }
  }, [pushToast, loadMeshOverview]);

  useEffect(() => {
    void refresh();
    void invoke<CleanCatalog>("get_clean_catalog")
      .then((c) => {
        setCatalog(c);
        // Live nodes migrate between feeds; default to every source so discovery is not
        // limited to a stale shortlist.
        if (!feedsInitializedRef.current && c.subscriptions.length > 0) {
          feedsInitializedRef.current = true;
          setSelectedFeeds(c.subscriptions.map((s) => s.id));
        }
      })
      .catch(() => {});
    void invoke<QuarantineEntry[]>("get_quarantine").then(setQuarantine).catch(() => {});
    void invoke<NetworkProfile[]>("get_network_profiles").then(setNetProfiles).catch(() => {});
    void invoke<{ network_key: string; ssid: string; is_wifi: boolean; is_new_wifi: boolean; competing_vpn?: string | null }>("get_current_network_info").then(setNetInfo).catch(() => {});
    void invoke<{ reachable: boolean; installed: boolean; version_matches: boolean }>("get_service_diagnostics").then(setSvcDiag).catch(() => {});
    void invoke<boolean>("get_autostart_enabled").then(setAutostart).catch(() => {});
    void invoke<boolean>("profile_configured")
      .then((saved) => {
        if (!saved && localStorage.getItem(ONBOARDING_KEY) !== "1") {
          setShowOnboarding(true);
        }
      })
      .catch(() => {});
    void invoke<string>("load_profile")
      .then((raw) => setProfile((prev) => parseProfileJson(raw, prev)))
      .catch(() => {});
    const timer = setInterval(() => void refresh(), 3000);
    return () => clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    if (!status.running) {
      setQuickProbe(null);
      setProbing(false);
      setClashProxies({});
      wasRunningRef.current = false;
      return;
    }
    if (!wasRunningRef.current) {
      wasRunningRef.current = true;
      setProbing(true);
      const t = window.setTimeout(() => {
        void invoke<QuickProbeResult>("quick_probe_tunnel")
          .then((res) => setQuickProbe(res))
          .catch(() => setQuickProbe({ ok: false, latency_ms: -1, exit_ip: null, detail: "Ошибка проверки выхода" }))
          .finally(() => setProbing(false));
        void invoke<HealthItem[]>("check_health").then(setHealth).catch(() => {});
        void invoke<ClaudeSafety>("check_claude_safety").then(setClaude).catch(() => {});
      }, 2200);
      return () => window.clearTimeout(t);
    }
  }, [status.running, profile.data_saver_enabled]);

  // Keep the exit-status pill honest while the tunnel is live: public nodes can die minutes
  // after connecting, so re-probe periodically instead of trusting the first check forever.
  useEffect(() => {
    if (!status.running) return;
    const timer = window.setInterval(() => {
      void invoke<QuickProbeResult>("quick_probe_tunnel")
        .then((res) => setQuickProbe(res))
        .catch(() => {});
    }, 25000);
    return () => window.clearInterval(timer);
  }, [status.running]);

  useEffect(() => {
    if (!status.running) {
      setSpeedUp(0);
      setSpeedDown(0);
      setSpeedHistory([]);
      setActiveConns(0);
      lastStatsRef.current = null;
      return;
    }
    const poll = async () => {
      try {
        const s = await invoke<{ upload_total: number; download_total: number; active_connections: number }>("get_clash_stats");
        const px = await invoke<ClashProxyState>("get_clash_proxies");
        setClashProxies(px);
        const now = Date.now();
        setActiveConns(s.active_connections);
        const prev = lastStatsRef.current;
        if (prev && now > prev.ts) {
          const dt = (now - prev.ts) / 1000;
          const up = Math.max(0, (s.upload_total - prev.up) / dt);
          const down = Math.max(0, (s.download_total - prev.down) / dt);
          setSpeedUp(up);
          setSpeedDown(down);
          setSpeedHistory((hist) => [...hist.slice(-29), { up, down }]);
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
    try {
      await action();
    } catch (err) {
      pushToast(`${label}: ${String(err)}`, "error");
    } finally {
      setBusy(false);
    }
  };

  const persistProfile = async (next: ProfileForm, notice?: string) => {
    setProfile(next);
    const savedMsg = await invoke<string>("save_profile", { profileJson: JSON.stringify(buildProfilePayload(next)) });
    setProfileSaved(true);
    pushToast(notice ?? savedMsg, "success");
  };

  const setField = <K extends keyof ProfileForm>(key: K, value: ProfileForm[K]) => {
    setProfile((prev) => ({ ...prev, [key]: value }));
  };

  const reloadProfile = async () => {
    const raw = await invoke<string>("load_profile");
    setProfile((prev) => parseProfileJson(raw, prev));
  };

  const applyScenario = (id: "train" | "ai_pro" | "hotel" | "home") =>
    run("Сценарий", async () => {
      const msg = await invoke<string>("apply_scenario", { scenario: id });
      await reloadProfile();
      await refresh();
      pushToast(msg, "success");
    });

  const refreshConnections = () =>
    run("Инспектор соединений", async () => {
      setConnections(await invoke<LiveConnection[]>("get_live_connections"));
    });

  // Shared discover + merge + persist body used by the Servers tab and MeshVPN refresh.
  const performDiscover = async (feedIdsOverride?: string[], dpiOverride?: boolean) => {
    const res = await invoke<{
      nodes: CustomServerNode[];
      fetched: number;
      alive: number;
      verified_clean: number;
      quarantined_count: number;
    }>("discover_quality_servers", {
      feedIds: feedIdsOverride ?? selectedFeeds,
      customUrl: customSubUrl.trim() || null,
      dpiResistantOnly: dpiOverride ?? dpiOnly,
      deepVerify: true,
    });
    if (res.nodes.length === 0) {
      const quarantineHint =
        quarantine.length > 0 ? " (часть узлов в карантине — сбросьте карантин в «Опциях»)" : "";
      pushToast(`Проверено ${res.fetched}, доступных DPI-стойких серверов не найдено${quarantineHint}`, "info");
      return;
    }
    const pinnedOld = profile.custom_servers.filter((old) => old.pinned);
    // Avoid resurrecting nodes that were already vetted (last_verified_ms > 0) and failed
    // every service check, while keeping fresh/unvetted or verified old nodes.
    const keepOld = profile.custom_servers.filter(
      (old) =>
        !old.pinned &&
        (old.verified_hf ||
          old.verified_claude ||
          old.verified_telegram ||
          (old.last_verified_ms || 0) === 0 ||
          (old.last_latency_ms || -1) > 0),
    );
    const mergedMap = new Map<string, CustomServerNode>();
    for (const node of [...pinnedOld, ...res.nodes, ...keepOld]) {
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
      pushToast(`Отобрано ${res.nodes.length} (сохраните профиль)`, "success");
    }
  };

  const runDiscover = () => run("Подбор серверов", performDiscover);

  const updateMeshSettings = (settings: MeshSettings) =>
    run("MeshVPN", async () => {
      const overview = await invoke<MeshOverview>("set_mesh_settings", { settings });
      setMeshOverview(overview);
      await reloadProfile();
      await refresh();
    });

  const toggleMesh = (enabled: boolean) =>
    updateMeshSettings({
      ...(meshOverview?.settings ?? profile.mesh ?? initialProfile.mesh),
      enabled,
    });

  // Reuses the existing discover merge, then deep-vets the pool so the planner
  // ranks real reachability; vet/persist failures are non-fatal for the overview.
  const refreshMesh = () =>
    run("MeshVPN", async () => {
      try {
        const allFeeds = catalog.subscriptions.length > 0 ? catalog.subscriptions.map((s) => s.id) : [];
        await performDiscover(allFeeds, false);
      } catch (err) {
        pushToast(`Подбор серверов: ${String(err)}`, "error");
      }
      try {
        const vet = await invoke<{ nodes: CustomServerNode[]; verified_clean: number }>(
          "vet_existing_servers",
        );
        if (profileSaved && vet.nodes.length > 0) {
          await persistProfile(
            { ...profile, custom_servers: vet.nodes },
            `MeshVPN: проверено узлов ${vet.nodes.length}, чистых ${vet.verified_clean}`,
          );
        }
      } catch {
        // Deep vet is optional here: discover already ran deep verification.
      }
      await reloadProfile().catch(() => {});
      await loadMeshOverview();
      // Apply the rebuilt mesh to a running tunnel: stop + start so sing-box loads the new groups.
      try {
        const cur = await invoke<TunnelStatus>("get_status");
        if (cur.running) {
          await invoke<string>("toggle_tunnel");
          await new Promise((resolve) => setTimeout(resolve, 800));
          await invoke<string>("toggle_tunnel");
        }
      } catch (err) {
        pushToast(`Перезапуск туннеля: ${String(err)}`, "error");
      }
      await refresh();
      try {
        setHealth(await invoke<HealthItem[]>("check_health"));
      } catch {
        // Health refresh after reconnect is best-effort.
      }
    });

  const checkHealthNow = () =>
    void run("Светофор", async () => {
      setHealth(await invoke<HealthItem[]>("check_health"));
      setClaude(await invoke<ClaudeSafety>("check_claude_safety"));
      setQuarantine(await invoke<QuarantineEntry[]>("get_quarantine"));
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
      if (profileSaved) await persistProfile(next, `${exists ? "Отключён" : "Добавлен"}: ${relay.name}`);
      else setProfile(next);
    });

  const selectPreferred = (tag: string) =>
    run("Выбор узла", async () => {
      const normalized = !tag || tag === "auto" ? "auto" : tag;
      const msg = await invoke<string>("select_active_server", { tag: normalized });
      setProfile((prev) => ({ ...prev, preferred_server_tag: normalized }));
      pushToast(msg, "success");
      await refresh();
      if (status.running) {
        setClashProxies(await invoke<ClashProxyState>("get_clash_proxies"));
      }
    });

  const selectSmartDns = (host: string) =>
    run("Smart DNS", async () => {
      const msg = await invoke<string>("select_smart_dns", { host });
      setProfile((prev) => ({ ...prev, smart_dns_host: host }));
      pushToast(msg, "success");
      await refresh();
    });

  const addDomain = (domain: string, route: "PROXY" | "DIRECT") =>
    run("Добавление домена", async () => {
      const msg = await invoke<string>("add_custom_domain", { domain, route });
      await reloadProfile();
      pushToast(msg, "success");
      if (domain === newDomain) setNewDomain("");
    });

  const addProcessToField = (field: "process_proxy" | "process_direct", exe: string) => {
    const items = profile[field].split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
    if (!items.some((i) => i.toLowerCase() === exe.toLowerCase())) {
      setField(field, [...items, exe].join(", "));
      pushToast(`${exe} добавлен в ${field === "process_proxy" ? "туннель" : "прямой доступ"}`, "success");
    }
  };

  const closeOnboarding = () => {
    localStorage.setItem(ONBOARDING_KEY, "1");
    setShowOnboarding(false);
  };

  const shellStatus: { tone: "neutral" | "ok" | "warn" | "danger"; label: string } = !status.running
    ? { tone: "neutral", label: "Отключено" }
    : quickProbe && !quickProbe.ok
      ? { tone: "danger", label: "Нет выхода" }
      : quickProbe?.ok
        ? { tone: "ok", label: "Защищено" }
        : { tone: "warn", label: "Подключение…" };

  const sidebarFooter = (
    <>
      <div className="rs-side-status">
        <StatusDot tone={shellStatus.tone} pulse={status.running && shellStatus.tone === "warn"} />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-[11.5px] font-bold text-rs-text">{shellStatus.label}</span>
          <span className="tnum block truncate text-[10px] text-rs-muted">
            {serviceOnline ? "CoreService" : "Portable"} · v2.6.0
            {status.running ? ` · ${formatTimer(status.uptime_seconds)}` : ""}
            {status.mixed_port && status.mixed_port !== 10808 ? ` · :${status.mixed_port}` : ""}
          </span>
        </span>
      </div>
      {netInfo?.ssid && (
        <div className="rs-side-status">
          <Icon name="wifi" size={14} className="flex-none text-rs-accent" />
          <span className="min-w-0 flex-1 truncate" title={netInfo.ssid}>
            {netInfo.ssid}
          </span>
        </div>
      )}
    </>
  );

  return (
    <div className="rs-shell">
      <SidebarNav tab={tab} onNavigate={setTab} footer={sidebarFooter} />

      <div className="rs-maincol">
        <header className="rs-topbar">
          <div className="rs-topbar-titles">
            <h1 className="rs-topbar-title">{PAGE_META[tab].title}</h1>
            <p className="rs-topbar-sub">{PAGE_META[tab].subtitle}</p>
          </div>
          <div className="rs-topbar-actions">
            <span className={cx("pill hidden sm:inline-flex", shellStatus.tone === "ok" && "pill-ok", shellStatus.tone === "warn" && "pill-warn", shellStatus.tone === "danger" && "pill-danger")}>
              <StatusDot tone={shellStatus.tone} pulse={shellStatus.tone === "warn"} />
              {shellStatus.label}
              {status.running && <span className="tnum opacity-80">· {formatTimer(status.uptime_seconds)}</span>}
            </span>
            <button
              type="button"
              className="btn btn-icon btn-sm"
              onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
              aria-label={theme === "dark" ? "Включить светлую тему" : "Включить тёмную тему"}
              title={theme === "dark" ? "Светлая тема" : "Тёмная тема"}
            >
              <Icon name={theme === "dark" ? "sun" : "moon"} size={15} />
            </button>
          </div>
        </header>

        <div className="rs-banner-stack">
          {netInfo?.competing_vpn && (
            <div className="banner banner-warn" role="status">
              <Icon name="alert" size={16} className="flex-none" />
              <span className="banner-body">
                Обнаружен другой VPN-адаптер (<span className="mono">{netInfo.competing_vpn}</span>). Отключите его перед запуском TUN.
              </span>
            </div>
          )}

          {svcDiag && (!svcDiag.reachable || !svcDiag.version_matches) && (
            <div className="banner banner-warn" role="status">
              <Icon name="shield" size={16} className="flex-none" />
              <span className="banner-body">
                {!svcDiag.reachable
                  ? "Служба RoadShieldCoreService не запущена (портативный режим)."
                  : "Установлена старая версия RoadShieldCoreService."}
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void run("Установка службы", async () => {
                    pushToast(await invoke<string>("install_or_update_core_service"), "success");
                    setSvcDiag(await invoke("get_service_diagnostics"));
                  })
                }
                className="btn btn-xs flex-none"
              >
                <Icon name="download" size={12} />
                Обновить (UAC)
              </button>
            </div>
          )}

          {desktopUpdate?.available && desktopUpdate.manifest && (
            <div className="banner banner-ok" role="status">
              <Icon name="sparkles" size={16} className="flex-none" />
              <span className="banner-body">
                Доступна версия <strong>v{desktopUpdate.manifest.version}</strong> (проверка SHA-256).
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void run("Установка обновления", async () => {
                    if (!desktopUpdate.manifest) return;
                    pushToast(await invoke<string>("install_desktop_update", { manifest: desktopUpdate.manifest }), "success");
                  })
                }
                className="btn-primary btn-xs flex-none"
              >
                Установить
              </button>
            </div>
          )}
        </div>

        <main className="rs-content">
          <div className="rs-content-inner">
      {tab === "home" && (
        <HomeTab
          status={status}
          profile={profile}
          meshOverview={meshOverview}
          busy={busy}
          speedUp={speedUp}
          speedDown={speedDown}
          speedHistory={speedHistory}
          activeConns={activeConns}
          clashProxies={clashProxies}
          watchdog={watchdog}
          pings={pings}
          smartDnsPings={smartDnsPings}
          catalog={catalog}
          health={health}
          claude={claude}
          audit={audit}
          speedtest={speedtest}
          quickProbe={quickProbe}
          probing={probing}
          onToggleTunnel={() => void run("Туннель", async () => { pushToast(await invoke<string>("toggle_tunnel"), "success"); await refresh(); })}
          onFixConnection={() => void run("Починить связь", async () => { pushToast(await invoke<string>("fix_connection"), "success"); await refresh(); })}
          onRetestUrltest={() =>
            void run("Переподбор узла", async () => {
              await invoke("retest_clash_urltest");
              const px = await invoke<ClashProxyState>("get_clash_proxies");
              setClashProxies(px);
              pushToast(`Узел обновлён: ${px.primary_now || px.non_worker_now || "auto"}`, "success");
            })
          }
          onRunHealth={checkHealthNow}
          onRunAudit={() => void run("IP & DNS Audit", async () => setAudit(await invoke<AuditResult>("run_ip_dns_audit")))}
          onRunSpeedtest={() =>
            void run("Speedtest", async () => {
              const res = await invoke<SpeedtestResult>("run_speedtest");
              setSpeedtest(res);
              pushToast(
                res.ok ? `Скорость: ${res.download_mbps.toFixed(1)} Мбит/с (TTFB ${res.ttfb_ms} мс)` : (res.error ?? "Speedtest ошибка"),
                res.ok ? "success" : "error",
              );
            })
          }
          onSwitchClaudeRoute={() =>
            void run("Маршрут Claude", async () => {
              const msg = await invoke<string>("switch_claude_route");
              await reloadProfile();
              pushToast(msg, "success");
            })
          }
          onSelectPreferred={(tag) => void selectPreferred(tag)}
          onSelectSmartDns={(host) => void selectSmartDns(host)}
          onApplyScenario={(id) => void applyScenario(id)}
          onSetRoutingMode={(mode) =>
            void run("Режим работы", async () => {
              const msg = await invoke<string>("set_routing_mode", { mode });
              await reloadProfile();
              await refresh();
              pushToast(msg, "success");
            })
          }
          onPersistProfile={(next, notice) => void persistProfile(next, notice).catch((e) => pushToast(String(e), "error"))}
          onSetField={setField}
          onOpenTab={setTab}
        />
      )}

      {tab === "servers" && (
        <ServersTab
          profile={profile}
          catalog={catalog}
          busy={busy}
          pings={pings}
          edgePings={edgePings}
          scan={scan}
          clashProxies={clashProxies}
          selectedFeeds={selectedFeeds}
          setSelectedFeeds={setSelectedFeeds}
          customSubUrl={customSubUrl}
          setCustomSubUrl={setCustomSubUrl}
          dpiOnly={dpiOnly}
          setDpiOnly={setDpiOnly}
          uriInput={uriInput}
          setUriInput={setUriInput}
          onDiscover={() => void runDiscover()}
          onDeepVet={() =>
            void run("Глубокий тест", async () => {
              const res = await invoke<{ nodes: CustomServerNode[]; verified_clean: number }>("vet_existing_servers");
              const next = { ...profile, custom_servers: res.nodes };
              if (profileSaved) await persistProfile(next, `Проверено: ${res.nodes.length}, чистых: ${res.verified_clean}`);
              else setProfile(next);
            })
          }
          onCleanDead={() =>
            void run("Очистка мёртвых", async () => {
              const res = await invoke<{
                nodes: CustomServerNode[];
                removed: number;
                kept: number;
                verified_clean: number;
                quarantined_count: number;
              }>("clean_dead_servers");
              await reloadProfile();
              pushToast(
                `Удалено мёртвых: ${res.removed}, осталось: ${res.kept} (чистых: ${res.verified_clean})`,
                res.kept > 0 ? "success" : "info",
              );
            })
          }
          onPingAll={() =>
            void run("Пинг серверов", async () => {
              const list = await invoke<ServerPing[]>("ping_servers");
              const map: Record<string, ServerPing> = {};
              for (const item of list) map[item.tag] = item;
              setPings(map);
              pushToast(`Проверено серверов: ${list.filter((i) => i.reachable).length}/${list.length}`, "success");
            })
          }
          onEdgeScan={() => void run("Edge IP", async () => setEdgePings(await invoke<ServerPing[]>("scan_edge_ips")))}
          onWarpScan={() => void run("WARP UDP", async () => setScan(await invoke<ScanResult>("scan_warp_endpoints")))}
          onToggleRelay={(r) => void toggleRelay(r)}
          onSelectPreferred={(tag) => void selectPreferred(tag)}
          onTogglePin={(id) =>
            void run("Закрепление", async () => {
              const msg = await invoke<string>("toggle_pin_server", { id });
              await reloadProfile();
              pushToast(msg, "success");
            })
          }
          onRemoveServer={(id) =>
            void run("Удаление сервера", async () => {
              const tag = customTag(id);
              const next = {
                ...profile,
                custom_servers: profile.custom_servers.filter((n) => n.id !== id),
                preferred_server_tag: profile.preferred_server_tag === tag ? "" : profile.preferred_server_tag,
              };
              if (profileSaved) await persistProfile(next, "Сервер удалён");
              else setProfile(next);
            })
          }
          onImportUris={(overrideText) =>
            void run("Импорт серверов", async () => {
              const payload = (overrideText ?? uriInput).trim();
              if (!payload) return;
              const res = await invoke<{ nodes: CustomServerNode[]; errors: string[] }>("import_server_uris", { rawText: payload });
              const merged = [
                ...profile.custom_servers.filter((old) => !res.nodes.some((n) => n.id === old.id)),
                ...res.nodes,
              ];
              const next = { ...profile, custom_servers: merged };
              setUriInput("");
              if (profileSaved) await persistProfile(next, `Импортировано серверов: ${res.nodes.length}`);
              else setProfile(next);
            })
          }
          onOpenRelayWizard={() => setShowRelayWizard(true)}
          onSaveSubUrl={(url) =>
            void run("Подписка", async () => {
              if (!url.startsWith("https://") || url.includes(" ")) return;
              const next = { ...profile, subscription_urls: Array.from(new Set([...profile.subscription_urls, url])) };
              setCustomSubUrl("");
              if (profileSaved) await persistProfile(next, "Подписка сохранена");
              else setProfile(next);
            })
          }
          onLoadPanelUrl={(url) =>
            void run("Панель подписки", async () => {
              if (!url.startsWith("https://") || url.includes(" ") || url.includes("?") || url.includes("#")) return;
              const saved = { ...profile, subscription_urls: Array.from(new Set([...profile.subscription_urls, url])) };
              setCustomSubUrl("");
              const res = await invoke<{ nodes: CustomServerNode[]; verified_clean: number }>("discover_quality_servers", {
                feedIds: [],
                customUrl: url,
                dpiResistantOnly: dpiOnly,
                deepVerify: true,
              });
              const merged = [...saved.custom_servers.filter((o) => !res.nodes.some((n) => n.id === o.id)), ...res.nodes];
              const next = { ...saved, custom_servers: merged };
              if (profileSaved) await persistProfile(next, `Панель: +${res.nodes.length} живых`);
              else setProfile(next);
            })
          }
          onRemoveSubUrl={(url) =>
            void run("Удаление подписки", async () => {
              const next = { ...profile, subscription_urls: profile.subscription_urls.filter((u) => u !== url) };
              if (profileSaved) await persistProfile(next, "Подписка удалена");
              else setProfile(next);
            })
          }
          onRefreshCustomSub={(url) =>
            void run("Обновление подписки", async () => {
              const res = await invoke<{ nodes: CustomServerNode[]; verified_clean: number }>("discover_quality_servers", {
                feedIds: [],
                customUrl: url,
                dpiResistantOnly: dpiOnly,
                deepVerify: true,
              });
              const merged = [...profile.custom_servers.filter((o) => !res.nodes.some((n) => n.id === o.id)), ...res.nodes];
              const next = { ...profile, custom_servers: merged };
              if (profileSaved) await persistProfile(next, `Подписка: +${res.nodes.length} живых`);
              else setProfile(next);
            })
          }
          onNotify={(msg) => pushToast(msg, "info")}
        />
      )}

      {tab === "routes" && (
        <RoutesTab
          profile={profile}
          busy={busy}
          connections={connections}
          srs={srs}
          newDomain={newDomain}
          setNewDomain={setNewDomain}
          newDomainRoute={newDomainRoute}
          setNewDomainRoute={setNewDomainRoute}
          showProcesses={showProcesses}
          setShowProcesses={setShowProcesses}
          runningProcesses={runningProcesses}
          procFilter={procFilter}
          setProcFilter={setProcFilter}
          onSetField={setField}
          onSaveProfile={() => void run("Сохранение маршрутов", async () => persistProfile(profile))}
          onAddDomain={(d, r) => void addDomain(d, r)}
          onOpenProcessPicker={() =>
            void run("Процессы Windows", async () => {
              setRunningProcesses(await invoke<string[]>("list_running_processes"));
              setShowProcesses(true);
            })
          }
          onAddProcess={addProcessToField}
          onRefreshConnections={() => void refreshConnections()}
          onCloseConnection={(id) =>
            void run("Закрытие соединения", async () => {
              pushToast(await invoke<string>("close_clash_connection", { id }), "info");
              setConnections(await invoke<LiveConnection[]>("get_live_connections"));
            })
          }
          onCloseAllConnections={() =>
            void run("Сброс соединений", async () => {
              pushToast(await invoke<string>("close_all_clash_connections"), "info");
              setConnections([]);
            })
          }
          onUpdateSrs={() => void run("Обновление .srs", async () => setSrs(await invoke<SrsResult>("update_srs", { targetDir: "rules" })))}
        />
      )}

      {tab === "mesh" && (
        <MeshTab
          profile={profile}
          overview={meshOverview}
          busy={busy}
          status={status}
          clashProxies={clashProxies}
          health={health}
          quickProbe={quickProbe}
          probing={probing}
          onToggleEnabled={(enabled) => toggleMesh(enabled)}
          onApplySettings={(settings) => updateMeshSettings(settings)}
          onRefresh={() => refreshMesh()}
          onToggleTunnel={() =>
            void run("Туннель", async () => {
              pushToast(await invoke<string>("toggle_tunnel"), "success");
              await refresh();
            })
          }
          onRunHealth={checkHealthNow}
        />
      )}

      {tab === "settings" && (
        <SettingsTab
          profile={profile}
          profileSaved={profileSaved}
          status={status}
          busy={busy}
          catalog={catalog}
          smartDnsPings={smartDnsPings}
          preset={preset}
          showSecrets={showSecrets}
          setShowSecrets={setShowSecrets}
          autostart={autostart}
          onToggleAutostart={(next) =>
            void run("Автозапуск", async () => {
              pushToast(await invoke<string>("set_autostart_enabled", { enabled: next }), "success");
              setAutostart(next);
            })
          }
          theme={theme}
          accent={accent}
          onSetTheme={setTheme}
          onSetAccent={setAccent}
          watchdog={watchdog}
          desktopUpdate={desktopUpdate}
          onCheckDesktopUpdate={() =>
            void run("Проверка обновления", async () => {
              const info = await invoke<DesktopUpdateInfo>("check_desktop_update");
              setDesktopUpdate(info);
              pushToast(
                info.available && info.manifest
                  ? `Доступно обновление RoadShield v${info.manifest.version}`
                  : `Установлена актуальная версия v${info.current_version}`,
                info.available ? "success" : "info",
              );
            })
          }
          onInstallDesktopUpdate={() =>
            void run("Установка обновления", async () => {
              if (!desktopUpdate?.manifest) return;
              pushToast(await invoke<string>("install_desktop_update", { manifest: desktopUpdate.manifest }), "success");
            })
          }
          onSaveProfile={() => void run("Сохранение профиля", async () => persistProfile(profile))}
          onLoadProfile={() => void run("Загрузка профиля", async () => { await reloadProfile(); pushToast("Профиль загружен (DPAPI)", "success"); })}
          onSetField={setField}
          onRunPreset={() =>
            void run("Пресет AmneziaWG", async () => {
              const p = await invoke<Preset>("regenerate_amnezia_preset");
              setPreset(p);
              setProfile((prev) => ({ ...prev, jc: p.jc, jmin: p.jmin, jmax: p.jmax }));
            })
          }
          onRegisterWarp={() =>
            void run("Регистрация WARP", async () => {
              const res = await invoke<{ ipv6: string; jc: number; jmin: number; jmax: number }>("register_warp_account");
              await reloadProfile();
              pushToast(`WARP зарегистрирован (${res.ipv6.slice(0, 18)}…)`, "success");
            })
          }
          onSetHotkey={(shortcut) =>
            void run("Горячая клавиша", async () => {
              const msg = await invoke<string>("set_global_hotkey", { shortcut });
              setField("global_hotkey", shortcut);
              pushToast(msg, "success");
            })
          }
          onRunDnsProbe={() =>
            void run("Пинг DNS", async () => {
              const list = await invoke<ServerPing[]>("probe_smart_dns_presets");
              const map: Record<string, ServerPing> = {};
              for (const item of list) map[item.tag] = item;
              setSmartDnsPings(map);
              const best = list.find((item) => item.reachable);
              pushToast(best ? `Быстрейший DNS: ${best.tag} (${best.detail || `${best.latency_ms} мс`})` : "DNS-серверы не ответили", "info");
            })
          }
          onAutoSelectBestDns={() =>
            void run("Автовыбор DNS", async () => {
              const list = await invoke<ServerPing[]>("probe_smart_dns_presets");
              const map: Record<string, ServerPing> = {};
              for (const item of list) map[item.tag] = item;
              setSmartDnsPings(map);
              const best = list.find((item) => item.reachable && item.tag.includes("malw.link")) || list.find((item) => item.reachable);
              if (!best) {
                pushToast("DNS-серверы не ответили", "error");
                return;
              }
              await selectSmartDns(best.tag);
              pushToast(`Автовыбран DNS: ${best.tag} (${best.detail || `${best.latency_ms} мс`})`, "success");
            })
          }
          onSelectSmartDns={(host) => void selectSmartDns(host)}
          onSetSystemProxy={(mode) =>
            void run("Прокси", async () => {
              const msg =
                mode === "Clear"
                  ? await invoke<string>("clear_system_proxy")
                  : await invoke<string>("set_system_proxy", { mode });
              pushToast(msg, "success");
            })
          }
          onCopyPac={() => {
            void navigator.clipboard?.writeText("http://127.0.0.1:10809/proxy.pac");
            pushToast("PAC URL скопирован", "success");
          }}
          onCopyPsCommand={() =>
            void run("Команда Windows", async () => {
              const cmd = await invoke<string>("get_windows_proxy_command", {
                phoneIp: "127.0.0.1",
                proxyPort: status.mixed_port ?? 10808,
                pacPort: 10809,
                user: profile.hotspot_user,
                pass: profile.hotspot_password,
              });
              void navigator.clipboard?.writeText(cmd);
              pushToast("Команда PowerShell скопирована", "success");
            })
          }
          helloLock={helloLock}
          onVerifyHello={() => void run("Hello", async () => pushToast((await invoke<boolean>("verify_windows_hello")) ? "Hello OK" : "Отменено", "info"))}
          onToggleHelloLock={() =>
            void run("Hello", async () => {
              pushToast(await invoke<string>(helloLock ? "disable_hello_lock" : "enable_hello_lock"), "success");
              setHelloLock(!helloLock);
            })
          }
          peerHost={peerHost}
          setPeerHost={setPeerHost}
          syncPin={syncPin}
          setSyncPin={setSyncPin}
          showPin={showPin}
          setShowPin={setShowPin}
          showSyncQr={showSyncQr}
          setShowSyncQr={setShowSyncQr}
          peers={peers}
          syncResult={syncResult}
          onGenPin={() => void run("PIN", async () => setSyncPin(await invoke<string>("generate_sync_pin")))}
          onDiscoverPeers={() => void run("mDNS", async () => setPeers(await invoke("discover_sync_peers", { timeoutMs: 5000 })))}
          onSyncServer={() => void run("Sync Server", async () => setSyncResult(JSON.stringify(await invoke("sync_as_server", { timeoutSecs: 60, pin: syncPin }))))}
          onSyncClient={() => void run("Sync Client", async () => setSyncResult(JSON.stringify(await invoke("sync_as_client", { host: peerHost, pin: syncPin }))))}
          onForgetPeer={() => {
            if (window.confirm("Забыть доверенное устройство?")) {
              void run("Забыть", async () => pushToast(await invoke<string>("forget_sync_peer"), "info"));
            }
          }}
          backupPassword={backupPassword}
          setBackupPassword={setBackupPassword}
          backupBlob={backupBlob}
          setBackupBlob={setBackupBlob}
          backupPayload={backupPayload}
          onExportBackup={() =>
            void run("Экспорт", async () =>
              setBackupBlob(
                await invoke<string>("create_rshield_backup", {
                  payloadJson: backupPayload || JSON.stringify(buildProfilePayload(profile)),
                  password: backupPassword,
                }),
              ),
            )
          }
          onImportBackup={() =>
            void run("Импорт", async () =>
              setBackupPayload(
                await invoke<string>("open_rshield_backup", { containerB64: backupBlob, password: backupPassword }),
              ),
            )
          }
          onDownloadRshieldFile={() => {
            try {
              const raw = atob(backupBlob.trim());
              const arr = new Uint8Array(raw.length);
              for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
              const blob = new Blob([arr], { type: "application/octet-stream" });
              const a = document.createElement("a");
              a.href = URL.createObjectURL(blob);
              a.download = "roadshield-profile.rshield";
              a.click();
              URL.revokeObjectURL(a.href);
              pushToast("Файл roadshield-profile.rshield сохранён", "success");
            } catch {
              pushToast("Некорректный base64 контейнера .rshield", "error");
            }
          }}
          onLoadRshieldFile={(b64) => {
            setBackupBlob(b64);
            pushToast("Файл .rshield загружен — введите пароль и нажмите «Импорт»", "info");
          }}
          quarantine={quarantine}
          netProfiles={netProfiles}
          showLogs={showLogs}
          coreLogs={coreLogs}
          onRefreshLogs={() => void run("Логи ядра", async () => { setCoreLogs(await invoke<string[]>("get_core_logs")); setShowLogs(true); })}
          onExportDiagnostics={() =>
            void run("Экспорт диагностики", async () => {
              const path = await invoke<string>("export_diagnostics");
              pushToast(`Диагностика сохранена: ${path}`, "success");
            })
          }
          onClearQuarantine={() => void run("Карантин", async () => { pushToast(await invoke<string>("clear_quarantine"), "success"); setQuarantine([]); })}
          onClearNetProfiles={() => void run("Сети", async () => { await invoke("clear_network_profiles"); setNetProfiles([]); pushToast("Память сетей очищена", "info"); })}
          onNotify={(msg) => pushToast(msg, "info")}
          onOpenOnboarding={() => setShowOnboarding(true)}
          currentSsid={netInfo?.is_wifi ? netInfo.ssid : undefined}
          killSwitchActive={killSwitchActive}
          onToggleKillSwitch={(next) =>
            void run("Kill Switch", async () => {
              pushToast(await invoke<string>("set_kill_switch_enabled", { enabled: next }), next ? "success" : "info");
              setKillSwitchActive(next);
            })
          }
          masqueStatus={masqueStatus}
          onToggleMasque={(next) =>
            void run("WARP MASQUE", async () => {
              const st = await invoke<MasqueStatus>("set_masque_enabled", { enabled: next });
              setMasqueStatus(st);
              setField("warp_masque_enabled", next);
              pushToast(next ? "WARP MASQUE включён" : "WARP MASQUE выключен", next ? "success" : "info");
            })
          }
          onRegisterMasque={() =>
            void run("Регистрация MASQUE", async () => {
              const st = await invoke<MasqueStatus>("register_masque");
              setMasqueStatus(st);
              pushToast(
                st.registered ? "WARP MASQUE зарегистрирован" : "WARP MASQUE не зарегистрирован",
                st.registered ? "success" : "error",
              );
            })
          }
          trafficStats={trafficStats}
          onResetTrafficStats={() =>
            void run("Сброс статистики", async () => {
              pushToast(await invoke<string>("reset_traffic_stats"), "info");
              setTrafficStats([]);
            })
          }
        />
      )}
          </div>
        </main>
      </div>

      <BottomNav tab={tab} onNavigate={setTab} />

      {showRelayWizard && (
        <PrivateRelayWizardModal
          onImportUri={(uri) =>
            void run("Импорт релея", async () => {
              const res = await invoke<{ nodes: CustomServerNode[]; errors: string[] }>("import_server_uris", { rawText: uri });
              if (res.nodes.length === 0) {
                pushToast(res.errors[0] ?? "Не удалось импортировать URI", "error");
                return;
              }
              const merged = [
                ...profile.custom_servers.filter((old) => !res.nodes.some((n) => n.id === old.id)),
                ...res.nodes,
              ];
              const next = { ...profile, custom_servers: merged };
              if (profileSaved) await persistProfile(next, `Релей добавлен: ${res.nodes[0].name}`);
              else setProfile(next);
            })
          }
          onNotify={(msg) => pushToast(msg, "success")}
          onClose={() => setShowRelayWizard(false)}
        />
      )}

      {showOnboarding && (
        <OnboardingModal
          busy={busy}
          onApplyScenario={(id) => void applyScenario(id)}
          onDiscover={() => void runDiscover()}
          onClose={closeOnboarding}
        />
      )}

      <ToastStack items={toasts} onDismiss={dismissToast} />
    </div>
  );
}
