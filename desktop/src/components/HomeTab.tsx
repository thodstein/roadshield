import type {
  AuditResult,
  ClashProxyState,
  ClaudeSafety,
  CleanCatalog,
  HealthItem,
  MeshOverview,
  ProfileForm,
  QuickProbeResult,
  ServerPing,
  SpeedPoint,
  SpeedtestResult,
  TunnelStatus,
  WatchdogStatus,
} from "../types";
import { customTag, describeMeshPath, formatRate, formatTimer, protocolBadge, regionFlag, SCENARIOS, tierForScore } from "../utils";
import { SpeedSparkline } from "./SpeedSparkline";

export function HomeTab(props: {
  status: TunnelStatus;
  profile: ProfileForm;
  meshOverview: MeshOverview | null;
  busy: boolean;
  speedUp: number;
  speedDown: number;
  speedHistory: SpeedPoint[];
  activeConns: number;
  clashProxies: ClashProxyState;
  watchdog: WatchdogStatus | null;
  pings: Record<string, ServerPing>;
  smartDnsPings: Record<string, ServerPing>;
  catalog: CleanCatalog;
  health: HealthItem[];
  claude: ClaudeSafety | null;
  audit: AuditResult | null;
  speedtest: SpeedtestResult | null;
  quickProbe: QuickProbeResult | null;
  probing: boolean;
  onToggleTunnel: () => void;
  onFixConnection: () => void;
  onRetestUrltest: () => void;
  onRunHealth: () => void;
  onRunAudit: () => void;
  onRunSpeedtest: () => void;
  onSwitchClaudeRoute: () => void;
  onSelectPreferred: (tag: string) => void;
  onSelectSmartDns: (host: string) => void;
  onApplyScenario: (id: "train" | "ai_pro" | "hotel" | "home") => void;
  onSetRoutingMode: (mode: "dns_only" | "smart" | "full") => void;
  onPersistProfile: (next: ProfileForm, notice?: string) => void;
  onSetField: <K extends keyof ProfileForm>(key: K, value: ProfileForm[K]) => void;
  onOpenTab: (tab: "servers" | "settings") => void;
}) {
  const {
    status,
    profile,
    meshOverview,
    busy,
    speedUp,
    speedDown,
    speedHistory,
    activeConns,
    clashProxies,
    watchdog,
    pings,
    smartDnsPings,
    catalog,
    health,
    claude,
    audit,
    speedtest,
    quickProbe,
    probing,
  } = props;
  const greenCount = health.filter((h) => h.status === "GREEN").length;
  const tunnelHealthy = status.running && (quickProbe ? quickProbe.ok : greenCount > 0 ? true : null);
  const tunnelFailed = status.running && !probing && ((quickProbe && !quickProbe.ok) || (health.length > 0 && greenCount === 0));
  const hasClashData = Boolean(
    clashProxies.primary_now ||
      clashProxies.non_worker_now ||
      clashProxies.mesh_auto_now ||
      clashProxies.mesh_group_now ||
      clashProxies.mesh_path_now ||
      clashProxies.claude_now,
  );
  const meshActive = status.running && Boolean(profile.mesh?.enabled) && Boolean(clashProxies.mesh_auto_now);
  const meshLoading = status.running && Boolean(profile.mesh?.enabled) && !meshActive && !hasClashData;
  const activeMeshPath = meshActive
    ? describeMeshPath(clashProxies.mesh_path_now || clashProxies.mesh_auto_now, profile, meshOverview?.plan ?? null)
    : null;
  const modeSummary = !status.running
    ? "Туннель не запущен · нажмите СТАРТ"
    : meshActive
      ? `MeshVPN активен${activeMeshPath ? ` · ${activeMeshPath.label}` : ""}${activeMeshPath?.countryCode ? ` (${activeMeshPath.countryCode})` : ""}`
      : meshLoading
        ? "Определение топологии…"
        : profile.mesh?.enabled
          ? "Mesh включён, но туннель запущен без mesh-групп — нажмите СТОП и СТАРТ"
          : `VPN (один узел) · ${clashProxies.primary_now || status.active_channel}`;
  const modeTone = !status.running
    ? "border-rs-border bg-rs-elevated text-rs-muted"
    : meshActive
      ? "border-rs-green/40 bg-rs-green/15 text-rs-green"
      : meshLoading
        ? "border-rs-border bg-rs-elevated text-rs-muted"
        : profile.mesh?.enabled
          ? "border-rs-yellow/40 bg-rs-yellow/15 text-rs-yellow"
          : "border-rs-accent/40 bg-rs-accent/15 text-rs-accent";
  const modeDot = !status.running
    ? "bg-rs-muted"
    : meshActive
      ? "bg-rs-green"
      : meshLoading
        ? "bg-rs-muted"
        : profile.mesh?.enabled
          ? "bg-rs-yellow"
          : "bg-rs-accent";

  return (
    <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5">
      <div className="rs-grid-wide">
        <section className="rs-card flex flex-col items-center gap-2.5 py-4">
          <div className="relative flex h-32 w-32 items-center justify-center">
            <div
              className={`absolute inset-0 rounded-full ${
                status.running
                  ? tunnelFailed
                    ? "bg-rs-red/20"
                    : probing || tunnelHealthy === null
                      ? "rs-pulse-ring bg-rs-yellow/20"
                      : "bg-rs-green/15"
                  : busy
                    ? "rs-pulse-ring bg-rs-yellow/20"
                    : "bg-rs-accent/10"
              }`}
            />
            <button
              type="button"
              onClick={props.onToggleTunnel}
              disabled={busy}
              className={`relative flex h-24 w-24 flex-col items-center justify-center rounded-full border-2 transition hover:scale-105 disabled:opacity-60 ${
                status.running
                  ? tunnelFailed
                    ? "border-rs-red bg-rs-red/20 text-rs-red"
                    : probing || tunnelHealthy === null
                      ? "border-rs-yellow bg-rs-yellow/20 text-rs-yellow"
                      : "border-rs-green bg-rs-green/20 text-rs-green"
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
          <div className="w-full text-center">
            <p className={`text-sm font-bold ${
              status.running
                ? tunnelFailed
                  ? "text-rs-red"
                  : probing || tunnelHealthy === null
                    ? "text-rs-yellow"
                    : "text-rs-green"
                : "text-rs-text"
            }`}>
              {status.running
                ? tunnelFailed
                  ? "Нет выхода через туннель"
                  : probing || tunnelHealthy === null
                    ? "Проверка связи…"
                    : "Подключено и работает"
                : busy
                  ? "Выполняется…"
                  : "Отключено"}
            </p>
            {status.running && quickProbe && (
              <p className={`mt-0.5 font-mono text-[10px] ${quickProbe.ok ? "text-rs-green" : "text-rs-red"}`}>
                {quickProbe.ok
                  ? `Выход: ${quickProbe.exit_ip ?? "OK"} • ${quickProbe.latency_ms} мс`
                  : quickProbe.detail}
              </p>
            )}
            <p className="mt-0.5 text-[11px] text-rs-muted">
              {status.running
                ? `${status.active_channel} • ${formatTimer(status.uptime_seconds)}`
                : profile.dns_only_mode
                  ? `Только DNS: ${profile.smart_dns_host || "dns.comss.one"} (без VPN)`
                  : !profile.preferred_server_tag || profile.preferred_server_tag === "auto"
                    ? `Авто urltest (${profile.custom_servers.length} узлов)`
                    : `Выбран: ${profile.preferred_server_tag}`}
            </p>
            <div
              className={`mt-2 inline-flex max-w-full items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-semibold ${modeTone}`}
              role="status"
              aria-live="polite"
            >
              <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${modeDot}`} />
              <span className="truncate" title={modeSummary}>
                {modeSummary}
              </span>
            </div>
            {status.running && (
              <div className="mt-2 space-y-1">
                <SpeedSparkline samples={speedHistory} />
                <p className="font-mono text-[10px] text-rs-accent">
                  ↑ {formatRate(speedUp)} &nbsp; ↓ {formatRate(speedDown)} &nbsp; • {activeConns} соед.
                </p>
                {(clashProxies.primary_now || clashProxies.non_worker_now) && (
                  <p className="truncate font-mono text-[9px] text-rs-muted">
                    Основной: {clashProxies.primary_now || "—"} • HF: {clashProxies.non_worker_now || clashProxies.huggingface_now || "—"}
                  </p>
                )}
                {watchdog && (
                  <p className="truncate text-[9px] text-rs-muted">
                    Watchdog:{" "}
                    <span className={watchdog.enabled ? (watchdog.consecutive_failures > 0 ? "text-rs-yellow" : "text-rs-green") : "text-rs-muted"}>
                      {watchdog.enabled ? (watchdog.consecutive_failures > 0 ? `сбой (${watchdog.consecutive_failures})` : "OK") : "выкл"}
                    </span>
                    {watchdog.auto_switches > 0 ? ` • автопереключ.: ${watchdog.auto_switches}` : ""}
                  </p>
                )}
              </div>
            )}
          </div>
          <div className="flex w-full flex-wrap gap-1.5 pt-1">
            <button type="button" onClick={props.onFixConnection} disabled={busy} className="rs-btn flex-1">
              Починить
            </button>
            <button type="button" onClick={props.onRunHealth} disabled={busy} className="rs-btn flex-1">
              Светофор
            </button>
            <button type="button" onClick={props.onRunAudit} disabled={busy} className="rs-btn flex-1">
              IP &amp; DNS
            </button>
            {status.running && (
              <button type="button" onClick={props.onRetestUrltest} disabled={busy} className="rs-btn flex-1">
                Сменить узел
              </button>
            )}
            {status.running && (
              <button type="button" onClick={props.onRunSpeedtest} disabled={busy} className="rs-btn flex-1">
                Скорость
              </button>
            )}
          </div>
          {speedtest && (
            <p className={`text-[10px] font-mono ${speedtest.ok ? "text-rs-green" : "text-rs-yellow"}`}>
              {speedtest.ok
                ? `↓ ${speedtest.download_mbps.toFixed(1)} Мбит/с • TTFB ${speedtest.ttfb_ms} мс • ${speedtest.endpoint}`
                : `Speedtest: ${speedtest.error ?? "ошибка"}`}
            </p>
          )}
        </section>

        <div className="flex flex-col gap-2.5">
          <section className="rs-card flex flex-col gap-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-rs-text">Светофор сервисов</h2>
              {health.length > 0 && (
                <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${greenCount >= 5 ? "bg-rs-green/15 text-rs-green" : "bg-rs-yellow/15 text-rs-yellow"}`}>
                  {greenCount}/{health.length}
                </span>
              )}
            </div>
            {health.length === 0 ? (
              <p className="text-[11px] text-rs-muted">
                Нажмите «Светофор» для проверки Telegram, Gemini, Antigravity, ChatGPT, Claude, Hugging Face, Perplexity и Discord.
              </p>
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
                        <p className="truncate text-[10px] font-semibold text-rs-text">{item.service}</p>
                        <p className="font-mono text-[9px]">{item.latency_ms >= 0 ? `${item.latency_ms} мс` : "недост."}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
            {claude && (
              <div className={`mt-1 flex items-center justify-between gap-2 rounded-lg px-2 py-1 text-[10px] ${claude.safe ? "bg-rs-green/10 text-rs-green" : "bg-rs-red/15 text-rs-red"}`}>
                <span>Claude Safety: {claude.safe ? "узел безопасен" : claude.warning ?? "риск для аккаунта"}</span>
                {!claude.safe && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={props.onSwitchClaudeRoute}
                    className="shrink-0 rounded bg-rs-red/25 px-2 py-0.5 text-[9px] font-semibold text-rs-text hover:bg-rs-red/40"
                  >
                    Сменить маршрут
                  </button>
                )}
              </div>
            )}
          </section>

          <section className="rs-card flex flex-col gap-1.5">
            <h2 className="text-xs font-semibold text-rs-text">Сценарии в 1 клик</h2>
            <div className="grid grid-cols-2 gap-1.5">
              {SCENARIOS.map((sc) => {
                const active = profile.active_scenario === sc.id;
                return (
                  <button
                    key={sc.id}
                    type="button"
                    disabled={busy}
                    onClick={() => props.onApplyScenario(sc.id)}
                    className={`rounded-xl border px-2 py-1.5 text-left transition ${
                      active
                        ? "border-rs-accent bg-rs-accent/20 text-rs-text"
                        : "border-rs-border bg-rs-elevated/70 text-rs-text hover:border-rs-accent/50"
                    }`}
                  >
                    <p className="text-[11px] font-semibold">
                      {sc.icon} {sc.title}
                    </p>
                    <p className="truncate text-[9px] text-rs-muted">{sc.hint}</p>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="rs-card flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-rs-text">Выбор сервера</h2>
              <button type="button" onClick={() => props.onOpenTab("servers")} className="text-[10px] text-rs-accent">
                Все ({profile.custom_servers.filter((n) => n.enabled).length}) →
              </button>
            </div>
            <select
              value={profile.preferred_server_tag || "auto"}
              onChange={(e) => props.onSelectPreferred(e.target.value)}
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
                      {node.pinned ? "★ " : ""}[{tier}] {regionFlag(node.region)} {node.name} ({node.grpc_service_name ? "REALITY gRPC" : node.http_upgrade ? "HTTPUPGRADE" : protocolBadge(node.protocol)}{lat >= 0 ? ` • ${lat}мс` : ""}{badges ? ` • ${badges}` : ""})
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
                onClick={() => props.onSelectPreferred("auto")}
                className={`rounded-md px-2 py-0.5 text-[10px] transition ${
                  !profile.preferred_server_tag || profile.preferred_server_tag === "auto"
                    ? "bg-rs-accent font-semibold text-slate-950"
                    : "border border-rs-border bg-rs-elevated text-rs-text"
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
                      onClick={() => props.onSelectPreferred(tag)}
                      className={`max-w-[140px] truncate rounded-md px-2 py-0.5 text-[10px] transition ${
                        active
                          ? "bg-rs-green font-semibold text-slate-950"
                          : "border border-rs-border bg-rs-elevated text-rs-text hover:border-rs-accent/50"
                      }`}
                    >
                      {regionFlag(node.region)} {node.name}
                    </button>
                  );
                })}
            </div>
          </section>

          <section className="rs-card flex flex-col gap-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-rs-text">DNS (без Cloudflare)</h2>
              <button type="button" onClick={() => props.onOpenTab("settings")} className="text-[10px] text-rs-accent">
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
                    onClick={() => props.onSelectSmartDns(dns.host)}
                    title={dns.description}
                    className={`rounded-md border px-2 py-0.5 text-[9px] font-medium transition ${
                      active
                        ? "border-rs-accent bg-rs-accent font-semibold text-slate-950"
                        : "border-rs-border bg-rs-elevated text-rs-text hover:border-rs-accent/50"
                    }`}
                  >
                    {dns.title.split(" ")[0]}
                    {ping?.reachable ? ` ${ping.latency_ms}мс` : ""}
                  </button>
                );
              })}
            </div>
          </section>
        </div>
      </div>

      <div className="rs-grid-wide">
        <section className="rs-card flex flex-col gap-2">
          <div className="flex gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={() => props.onSetRoutingMode("dns_only")}
              className={`flex-1 rounded-lg px-2 py-1.5 text-[11px] font-medium transition ${
                profile.dns_only_mode ? "bg-rs-accent font-semibold text-slate-950" : "border border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              Только DNS
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => props.onSetRoutingMode("smart")}
              className={`flex-1 rounded-lg px-2 py-1.5 text-[11px] font-medium transition ${
                !profile.dns_only_mode && !profile.full_tunnel_mode ? "bg-rs-accent font-semibold text-slate-950" : "border border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              Умный VPN
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => props.onSetRoutingMode("full")}
              className={`flex-1 rounded-lg px-2 py-1.5 text-[11px] font-medium transition ${
                !profile.dns_only_mode && profile.full_tunnel_mode ? "bg-rs-accent font-semibold text-slate-950" : "border border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              Весь трафик
            </button>
          </div>
          <p className="text-[10px] text-rs-muted">
            {profile.dns_only_mode
              ? `Без VPN-туннеля: шифруется только DNS напрямую (${profile.smart_dns_host || "dns.comss.one"}).`
              : profile.full_tunnel_mode
                ? "Полный VPN: весь трафик через туннель."
                : "Умный VPN: AI, Telegram, Dev и YouTube через VPN; .ru напрямую."}
          </p>
          <label className="flex items-center justify-between text-[11px] text-rs-text">
            <span>Роуминг / Экономия (Data Saver)</span>
            <input
              type="checkbox"
              checked={profile.data_saver_enabled}
              onChange={(e) => props.onSetField("data_saver_enabled", e.target.checked)}
              className="accent-sky-400"
            />
          </label>
          <div className="grid grid-cols-2 gap-1.5 pt-0.5">
            <button
              type="button"
              onClick={() => props.onPersistProfile({ ...profile, transit_mode: !profile.transit_mode }, !profile.transit_mode ? "Режим поезда: 45 с" : "Обычный режим: 3 мин")}
              className={`rounded-lg border px-2 py-1 text-[10px] font-medium transition ${
                profile.transit_mode ? "border-rs-green/50 bg-rs-green/15 text-rs-green" : "border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              Режим поезда (45с)
            </button>
            <button
              type="button"
              onClick={() => props.onPersistProfile({ ...profile, cloudflare_free_mode: !profile.cloudflare_free_mode }, !profile.cloudflare_free_mode ? "Режим «Без Cloudflare» вкл." : "Cloudflare/WARP в автопуле")}
              className={`rounded-lg border px-2 py-1 text-[10px] font-medium transition ${
                profile.cloudflare_free_mode ? "border-rs-accent/60 bg-rs-accent/20 text-rs-accent" : "border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              Без Cloudflare
            </button>
          </div>
        </section>
      </div>

      {audit && (
        <section className="rs-card space-y-1 text-[11px]">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold text-rs-text">IP &amp; DNS Audit</h2>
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
          {audit.leak_detail && <p className="text-[10px] text-rs-muted">{audit.leak_detail}</p>}
          <p className="flex justify-between"><span className="text-rs-muted">Direct IP</span><span className="font-mono">{audit.direct_ip ?? "—"}</span></p>
          <p className="flex justify-between">
            <span className="text-rs-muted">Выход</span>
            <span className="font-mono">{audit.exit_ip ? `${audit.exit_ip.ip} (${audit.exit_ip.country ?? "?"})` : "—"}</span>
          </p>
          {audit.exit_ipv6 && (
            <p className="flex justify-between"><span className="text-rs-muted">IPv6 выход</span><span className="font-mono text-[10px]">{audit.exit_ipv6}</span></p>
          )}
          <p className="flex justify-between"><span className="text-rs-muted">DNS</span><span className="font-mono">{audit.dns_resolver ?? "—"}</span></p>
          {audit.error && <p className="text-[10px] text-rs-yellow">{audit.error}</p>}
        </section>
      )}
    </div>
  );
}
