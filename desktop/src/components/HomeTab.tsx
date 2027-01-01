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
import {
  customTag,
  describeMeshPath,
  formatRate,
  formatTimer,
  protocolBadge,
  regionFlag,
  SCENARIOS,
  tierForScore,
} from "../utils";
import { SpeedSparkline } from "./SpeedSparkline";
import { Icon } from "./icons";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  healthTone,
  Segmented,
  StatusDot,
  ToggleRow,
  cx,
  formatLatency,
} from "./ui";

type ModeTone = "neutral" | "ok" | "warn" | "accent";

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
  const tunnelFailed =
    status.running && !probing && ((quickProbe && !quickProbe.ok) || (health.length > 0 && greenCount === 0));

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
          ? "Mesh включён, но туннель без mesh-групп — нажмите СТОП и СТАРТ"
          : `VPN (один узел) · ${clashProxies.primary_now || status.active_channel}`;

  const modeTone: ModeTone = !status.running
    ? "neutral"
    : meshActive
      ? "ok"
      : meshLoading
        ? "neutral"
        : profile.mesh?.enabled
          ? "warn"
          : "accent";

  type PowerTone = "accent" | "ok" | "warn" | "danger";
  const powerState: PowerTone = !status.running
    ? busy
      ? "warn"
      : "accent"
    : tunnelFailed
      ? "danger"
      : probing || tunnelHealthy === null
        ? "warn"
        : "ok";

  const powerStyles: Record<PowerTone, { ring: string; btn: string; title: string }> = {
    accent: {
      ring: "bg-[rgb(var(--rs-accent)/0.10)]",
      btn: "border-[rgb(var(--rs-accent)/0.65)] bg-[rgb(var(--rs-accent)/0.14)] text-[rgb(var(--rs-accent))] shadow-[0_0_44px_-10px_rgb(var(--rs-accent)/0.7)]",
      title: "text-[rgb(var(--rs-text))]",
    },
    ok: {
      ring: "bg-[rgb(var(--ok)/0.14)]",
      btn: "border-[rgb(var(--ok)/0.7)] bg-[rgb(var(--ok)/0.14)] text-[rgb(var(--ok))] shadow-[0_0_48px_-8px_rgb(var(--ok)/0.65)]",
      title: "t-ok",
    },
    warn: {
      ring: "rs-pulse-ring bg-[rgb(var(--warn)/0.16)]",
      btn: "border-[rgb(var(--warn)/0.7)] bg-[rgb(var(--warn)/0.14)] text-[rgb(var(--warn))]",
      title: "t-warn",
    },
    danger: {
      ring: "bg-[rgb(var(--danger)/0.16)]",
      btn: "border-[rgb(var(--danger)/0.75)] bg-[rgb(var(--danger)/0.15)] text-[rgb(var(--danger))] shadow-[0_0_48px_-8px_rgb(var(--danger)/0.6)]",
      title: "t-danger",
    },
  };
  const ps = powerStyles[powerState];

  const statusTitle = status.running
    ? tunnelFailed
      ? "Нет выхода через туннель"
      : probing || tunnelHealthy === null
        ? "Проверка связи…"
        : "Подключено и работает"
    : busy
      ? "Выполняется…"
      : "Отключено";

  const routingMode: "dns" | "smart" | "full" = profile.dns_only_mode
    ? "dns"
    : profile.full_tunnel_mode
      ? "full"
      : "smart";

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <div className="dash-grid">
        {/* ----------------------------- Connection hero ----------------------------- */}
        <Card className="dash-hero !p-5">
          <div className="flex items-center gap-4 sm:gap-5">
            <div className="relative h-[96px] w-[96px] flex-none sm:h-[108px] sm:w-[108px]">
              <div className={cx("power-ring", ps.ring)} aria-hidden="true" />
              <button
                type="button"
                onClick={props.onToggleTunnel}
                disabled={busy}
                aria-label={status.running ? "Остановить туннель" : "Запустить туннель"}
                className={cx("power-btn", ps.btn)}
              >
                <Icon name="power" size={30} strokeWidth={2.2} />
                <span className="power-label">{status.running ? "СТОП" : "СТАРТ"}</span>
              </button>
            </div>

            <div className="min-w-0 flex-1">
              <h2 className={cx("text-[17px] font-extrabold leading-tight tracking-tight sm:text-[19px]", ps.title)}>
                {statusTitle}
              </h2>
              <p className="mt-1 truncate text-[11.5px] text-[rgb(var(--rs-muted))]" title={status.active_channel}>
                {status.running ? (
                  <>
                    {status.active_channel} · <span className="tnum">{formatTimer(status.uptime_seconds)}</span>
                  </>
                ) : profile.dns_only_mode ? (
                  `Только DNS: ${profile.smart_dns_host || "dns.comss.one"} (без VPN)`
                ) : !profile.preferred_server_tag || profile.preferred_server_tag === "auto" ? (
                  `Авто urltest · ${profile.custom_servers.length} узлов`
                ) : (
                  `Выбран: ${profile.preferred_server_tag}`
                )}
              </p>

              <div
                className={cx(
                  "pill mt-2 max-w-full",
                  modeTone === "ok" && "pill-ok",
                  modeTone === "warn" && "pill-warn",
                  modeTone === "accent" && "pill-accent",
                )}
                role="status"
                aria-live="polite"
              >
                <StatusDot tone={modeTone === "neutral" ? "neutral" : modeTone} pulse={meshLoading} />
                <span className="truncate" title={modeSummary}>
                  {modeSummary}
                </span>
              </div>
            </div>
          </div>

          {status.running && (
            <div className="mt-4 flex flex-col gap-2.5">
              <div className="grid grid-cols-3 gap-2">
                <div className="metric !p-2.5">
                  <span className="metric-label">Отдача</span>
                  <span className="metric-value !text-[13.5px] t-ok tnum">↑ {formatRate(speedUp)}</span>
                </div>
                <div className="metric !p-2.5">
                  <span className="metric-label">Загрузка</span>
                  <span className="metric-value !text-[13.5px] t-accent tnum">↓ {formatRate(speedDown)}</span>
                </div>
                <div className="metric !p-2.5">
                  <span className="metric-label">Соединений</span>
                  <span className="metric-value !text-[13.5px] tnum">{activeConns}</span>
                </div>
              </div>
              <SpeedSparkline samples={speedHistory} />
              {(clashProxies.primary_now || clashProxies.non_worker_now) && (
                <p className="truncate font-mono text-[10px] text-[rgb(var(--rs-muted))]">
                  Основной: {clashProxies.primary_now || "—"} · HF:{" "}
                  {clashProxies.non_worker_now || clashProxies.huggingface_now || "—"}
                </p>
              )}
              {watchdog && (
                <p className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10.5px] text-[rgb(var(--rs-muted))]">
                  <span className="font-semibold">Watchdog:</span>
                  <span className={watchdog.enabled ? (watchdog.consecutive_failures > 0 ? "t-warn" : "t-ok") : "t-muted"}>
                    {watchdog.enabled ? (watchdog.consecutive_failures > 0 ? `сбой (${watchdog.consecutive_failures})` : "в норме") : "выключен"}
                  </span>
                  {watchdog.auto_switches > 0 && <span>· автопереключений: {watchdog.auto_switches}</span>}
                </p>
              )}
            </div>
          )}

          <div className="mt-4 flex flex-wrap gap-2">
            <Button size="sm" icon="wand" onClick={props.onFixConnection} disabled={busy} className="min-w-[104px] flex-1">
              Починить
            </Button>
            <Button size="sm" icon="activity" onClick={props.onRunHealth} disabled={busy} className="min-w-[104px] flex-1">
              Светофор
            </Button>
            <Button size="sm" icon="globe" onClick={props.onRunAudit} disabled={busy} className="min-w-[104px] flex-1">
              IP &amp; DNS
            </Button>
            {status.running && (
              <Button size="sm" icon="refresh" onClick={props.onRetestUrltest} disabled={busy} className="min-w-[104px] flex-1">
                Сменить узел
              </Button>
            )}
            {status.running && (
              <Button size="sm" icon="gauge" onClick={props.onRunSpeedtest} disabled={busy} loading={busy} className="min-w-[104px] flex-1">
                Скорость
              </Button>
            )}
          </div>

          {speedtest && (
            <p className={cx("mt-2.5 rounded-lg px-2.5 py-1.5 font-mono text-[10.5px]", speedtest.ok ? "bg-[rgb(var(--ok)/0.09)] t-ok" : "bg-[rgb(var(--warn)/0.1)] t-warn")}>
              {speedtest.ok
                ? `↓ ${speedtest.download_mbps.toFixed(1)} Мбит/с · TTFB ${speedtest.ttfb_ms} мс · ${speedtest.endpoint}`
                : `Speedtest: ${speedtest.error ?? "ошибка"}`}
            </p>
          )}
        </Card>

        {/* --------------------------- Right: health + routing -------------------------- */}
        <div className="dash-side flex min-w-0 flex-col gap-4">
          <Card
            icon="activity"
            title="Светофор сервисов"
            action={
              health.length > 0 ? (
                <Badge tone={greenCount >= 5 ? "ok" : "warn"}>
                  {greenCount}/{health.length}
                </Badge>
              ) : undefined
            }
          >
            {health.length === 0 ? (
              <EmptyState
                icon="activity"
                title="Светофор ещё не запущен"
                body="Проверьте Telegram, Gemini, Antigravity, ChatGPT, Claude, Hugging Face, Perplexity и Discord — каждый через активный туннель."
                action={
                  <Button size="sm" variant="primary" icon="activity" onClick={props.onRunHealth} disabled={busy}>
                    Проверить сервисы
                  </Button>
                }
              />
            ) : (
              <div className="grid grid-cols-2 gap-2 min-[560px]:grid-cols-4">
                {health.map((item) => {
                  const tone = healthTone(item.status);
                  return (
                    <div
                      key={item.service}
                      className={cx(
                        "flex items-center gap-2 rounded-xl border px-2.5 py-2",
                        tone === "ok" && "border-[rgb(var(--ok)/0.25)] bg-[rgb(var(--ok)/0.07)]",
                        tone === "warn" && "border-[rgb(var(--warn)/0.28)] bg-[rgb(var(--warn)/0.07)]",
                        tone === "danger" && "border-[rgb(var(--danger)/0.28)] bg-[rgb(var(--danger)/0.07)]",
                        tone === "neutral" && "border-[rgb(var(--rs-border))] bg-[rgb(var(--rs-elevated)/0.5)]",
                      )}
                    >
                      <StatusDot tone={tone} />
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-[11px] font-bold text-[rgb(var(--rs-text))]">{item.service}</p>
                        <p className="tnum font-mono text-[9.5px] text-[rgb(var(--rs-muted))]">{formatLatency(item.latency_ms)}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {claude && (
              <div
                className={cx(
                  "mt-3 flex items-center justify-between gap-2 rounded-xl border px-3 py-2",
                  claude.safe
                    ? "border-[rgb(var(--ok)/0.28)] bg-[rgb(var(--ok)/0.08)]"
                    : "border-[rgb(var(--danger)/0.35)] bg-[rgb(var(--danger)/0.1)]",
                )}
              >
                <span className={cx("flex min-w-0 items-center gap-2 text-[11.5px] font-semibold", claude.safe ? "t-ok" : "t-danger")}>
                  <Icon name={claude.safe ? "shield-check" : "alert"} size={16} className="flex-none" />
                  <span className="truncate">
                    Claude Safety: {claude.safe ? "узел безопасен" : claude.warning ?? "риск для аккаунта"}
                  </span>
                </span>
                {!claude.safe && (
                  <Button size="xs" variant="danger" onClick={props.onSwitchClaudeRoute} disabled={busy} className="flex-none">
                    Сменить маршрут
                  </Button>
                )}
              </div>
            )}
          </Card>

          <Card icon="route" title="Режим работы">
            <Segmented
              ariaLabel="Режим маршрутизации"
              value={routingMode}
              onChange={(m) => props.onSetRoutingMode(m === "dns" ? "dns_only" : m === "full" ? "full" : "smart")}
              options={[
                { value: "dns", label: "Только DNS" },
                { value: "smart", label: "Умный VPN" },
                { value: "full", label: "Весь трафик" },
              ]}
            />
            <p className="mt-2.5 text-[11.5px] leading-relaxed text-[rgb(var(--rs-muted))]">
              {profile.dns_only_mode
                ? `Без VPN-туннеля: шифруется только DNS напрямую (${profile.smart_dns_host || "dns.comss.one"}).`
                : profile.full_tunnel_mode
                  ? "Полный VPN: весь трафик проходит через туннель."
                  : "Умный VPN: AI, Telegram, Dev и YouTube через VPN; российские сайты — напрямую."}
            </p>
            <div className="mt-1">
              <ToggleRow
                title="Роуминг / Экономия трафика"
                subtitle="Data Saver: сжимает и ограничивает тяжёлый трафик"
                checked={profile.data_saver_enabled}
                onChange={(v) => props.onSetField("data_saver_enabled", v)}
              />
            </div>
            <div className="mt-2 grid grid-cols-1 gap-2 min-[460px]:grid-cols-2">
              <button
                type="button"
                aria-pressed={profile.transit_mode}
                disabled={busy}
                onClick={() =>
                  props.onPersistProfile(
                    { ...profile, transit_mode: !profile.transit_mode },
                    !profile.transit_mode ? "Режим поезда: 45 с" : "Обычный режим: 3 мин",
                  )
                }
                className={cx(
                  "list-row !p-2.5 text-left",
                  profile.transit_mode && "!border-[rgb(var(--ok)/0.5)] !bg-[rgb(var(--ok)/0.1)]",
                )}
              >
                <Icon name="bolt" size={16} className={profile.transit_mode ? "t-ok" : "t-muted"} />
                <span className="min-w-0">
                  <span className="block text-[11.5px] font-bold">Режим поезда</span>
                  <span className="block text-[10px] text-[rgb(var(--rs-muted))]">Быстрый urltest · 45 с</span>
                </span>
              </button>
              <button
                type="button"
                aria-pressed={profile.cloudflare_free_mode}
                disabled={busy}
                onClick={() =>
                  props.onPersistProfile(
                    { ...profile, cloudflare_free_mode: !profile.cloudflare_free_mode },
                    !profile.cloudflare_free_mode ? "Режим «Без Cloudflare» включён" : "Cloudflare/WARP возвращены в автопул",
                  )
                }
                className={cx(
                  "list-row !p-2.5 text-left",
                  profile.cloudflare_free_mode && "!border-[rgb(var(--rs-accent)/0.55)] !bg-[rgb(var(--rs-accent)/0.1)]",
                )}
              >
                <Icon name="shield" size={16} className={profile.cloudflare_free_mode ? "t-accent" : "t-muted"} />
                <span className="min-w-0">
                  <span className="block text-[11.5px] font-bold">Без Cloudflare</span>
                  <span className="block text-[10px] text-[rgb(var(--rs-muted))]">Только свои и публичные узлы</span>
                </span>
              </button>
            </div>
          </Card>
        </div>
      </div>

      {/* --------------------------- Scenarios + server + DNS -------------------------- */}
      <div className="rs-grid-wide">
        <Card icon="sparkles" title="Сценарии в один клик">
          <div className="grid grid-cols-2 gap-2">
            {SCENARIOS.map((sc) => {
              const active = profile.active_scenario === sc.id;
              return (
                <button
                  key={sc.id}
                  type="button"
                  disabled={busy}
                  aria-pressed={active}
                  onClick={() => props.onApplyScenario(sc.id)}
                  className={cx(
                    "flex flex-col items-start gap-1 rounded-xl border p-3 text-left transition",
                    active
                      ? "border-[rgb(var(--rs-accent)/0.6)] bg-[rgb(var(--rs-accent)/0.13)]"
                      : "border-[rgb(var(--rs-border)/0.8)] bg-[rgb(var(--rs-elevated)/0.45)] hover:border-[rgb(var(--rs-accent)/0.45)] hover:bg-[rgb(var(--rs-elevated)/0.75)]",
                  )}
                >
                  <span className="flex items-center gap-2 text-[12.5px] font-bold">
                    <span aria-hidden="true" className="text-[15px] leading-none">
                      {sc.icon}
                    </span>
                    {sc.title}
                    {active && (
                      <span className="t-accent">
                        <Icon name="check" size={14} />
                      </span>
                    )}
                  </span>
                  <span className="text-[10px] leading-snug text-[rgb(var(--rs-muted))]">{sc.hint}</span>
                </button>
              );
            })}
          </div>
        </Card>

        <Card
          icon="server"
          title="Выбор сервера"
          action={
            <button type="button" onClick={() => props.onOpenTab("servers")} className="card-action">
              Все ({profile.custom_servers.filter((n) => n.enabled).length}) →
            </button>
          }
        >
          <label className="field">
            <span className="sr-only">Активный сервер</span>
            <select
              value={profile.preferred_server_tag || "auto"}
              onChange={(e) => props.onSelectPreferred(e.target.value)}
              disabled={busy}
              className="input"
              aria-label="Активный сервер"
            >
              <option value="auto">Авто (urltest — лучший узел)</option>
              {profile.custom_servers
                .filter((n) => n.enabled)
                .map((node) => {
                  const tag = customTag(node.id);
                  const lat = pings[tag]?.reachable ? pings[tag].latency_ms : (node.last_latency_ms ?? -1);
                  const tier = tierForScore(node.quality_score ?? 0);
                  const badges = [node.verified_hf ? "HF" : "", node.verified_claude ? "AI" : "", node.verified_telegram ? "TG" : ""]
                    .filter(Boolean)
                    .join("/");
                  return (
                    <option key={node.id} value={tag}>
                      {node.pinned ? "★ " : ""}[{tier}] {regionFlag(node.region)} {node.name} (
                      {node.grpc_service_name
                        ? "REALITY gRPC"
                        : node.http_upgrade
                          ? "HTTPUPGRADE"
                          : protocolBadge(node.protocol)}
                      {lat >= 0 ? ` · ${lat} мс` : ""}
                      {badges ? ` · ${badges}` : ""})
                    </option>
                  );
                })}
              <option value="warp-amnezia-out">WARP + AmneziaWG (UDP)</option>
              <option value="cf-worker-vless-out">Cloudflare Worker (резерв)</option>
              {catalog.relays
                .filter((r) => profile.extra_worker_relays.includes(r.id))
                .map((relay) => (
                  <option key={relay.id} value={relay.outbound_tag}>
                    Worker · {relay.region} {relay.name}
                  </option>
                ))}
            </select>
          </label>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={() => props.onSelectPreferred("auto")}
              aria-pressed={!profile.preferred_server_tag || profile.preferred_server_tag === "auto"}
              className={cx(
                "chip",
                (!profile.preferred_server_tag || profile.preferred_server_tag === "auto") && "is-active",
              )}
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
                    aria-pressed={active}
                    className={cx("chip max-w-[180px]", active && "is-active")}
                    title={node.name}
                  >
                    <span aria-hidden="true">{regionFlag(node.region)}</span>
                    <span className="truncate">{node.name}</span>
                  </button>
                );
              })}
          </div>
        </Card>

        <Card
          icon="globe"
          title="DNS без Cloudflare"
          action={
            <button type="button" onClick={() => props.onOpenTab("settings")} className="card-action">
              Все ({catalog.smart_dns.length}) →
            </button>
          }
        >
          <div className="flex flex-wrap gap-1.5">
            {catalog.smart_dns.length === 0 && <p className="t-sm t-muted">Каталог DNS загружается…</p>}
            {catalog.smart_dns.slice(0, 8).map((dns) => {
              const active = profile.smart_dns_host.toLowerCase() === dns.host.toLowerCase();
              const ping = smartDnsPings[dns.host];
              return (
                <button
                  key={dns.host}
                  type="button"
                  disabled={busy}
                  onClick={() => props.onSelectSmartDns(dns.host)}
                  title={dns.description}
                  aria-pressed={active}
                  className={cx("chip", active && "is-active")}
                >
                  {dns.title.split(" ")[0]}
                  {ping?.reachable ? <span className="tnum opacity-80">{ping.latency_ms} мс</span> : null}
                </button>
              );
            })}
          </div>
        </Card>
      </div>

      {/* --------------------------------- Audit --------------------------------- */}
      {audit && (
        <Card
          icon="shield"
          title="IP & DNS Audit"
          action={
            audit.leak_status ? (
              <Badge tone={audit.leak_status === "PROTECTED" ? "ok" : audit.leak_status === "LEAK" ? "danger" : "warn"}>
                {audit.leak_status === "PROTECTED" ? "Защищено" : audit.leak_status === "LEAK" ? "Утечка" : "Внимание"}
              </Badge>
            ) : undefined
          }
        >
          {audit.leak_detail && <p className="mb-2 text-[11.5px] text-[rgb(var(--rs-muted))]">{audit.leak_detail}</p>}
          <div className="grid grid-cols-1 gap-2 min-[560px]:grid-cols-2">
            <div className="list-row !cursor-default">
              <span className="w-20 flex-none text-[10.5px] font-semibold uppercase tracking-wide text-[rgb(var(--rs-muted))]">Direct IP</span>
              <span className="t-mono min-w-0 truncate">{audit.direct_ip ?? "—"}</span>
            </div>
            <div className="list-row !cursor-default">
              <span className="w-20 flex-none text-[10.5px] font-semibold uppercase tracking-wide text-[rgb(var(--rs-muted))]">Выход</span>
              <span className="t-mono min-w-0 truncate">
                {audit.exit_ip ? `${audit.exit_ip.ip} (${audit.exit_ip.country ?? "?"})` : "—"}
              </span>
            </div>
            {audit.exit_ipv6 && (
              <div className="list-row !cursor-default min-[560px]:col-span-2">
                <span className="w-20 flex-none text-[10.5px] font-semibold uppercase tracking-wide text-[rgb(var(--rs-muted))]">IPv6</span>
                <span className="t-mono min-w-0 truncate text-[11px]">{audit.exit_ipv6}</span>
              </div>
            )}
            <div className="list-row !cursor-default min-[560px]:col-span-2">
              <span className="w-20 flex-none text-[10.5px] font-semibold uppercase tracking-wide text-[rgb(var(--rs-muted))]">DNS</span>
              <span className="t-mono min-w-0 truncate">{audit.dns_resolver ?? "—"}</span>
            </div>
          </div>
          {audit.error && <p className="mt-2 text-[11px] t-warn">{audit.error}</p>}
        </Card>
      )}
    </div>
  );
}
