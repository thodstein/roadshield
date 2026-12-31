import { useEffect, useMemo, useState } from "react";
import type {
  ClashProxyState,
  HealthItem,
  MeshOverview,
  MeshPath,
  MeshSettings,
  ProfileForm,
  QuickProbeResult,
  TunnelStatus,
} from "../types";
import { customTag, describeMeshPath, regionFlag } from "../utils";

/**
 * MeshVPN (SmartRoute) tab — presentational only. All Tauri I/O lives in App;
 * this component renders the deterministic planner overview and collects
 * settings changes through typed callbacks.
 */

const WARNING_TEXT: Record<string, string> = {
  "mesh-no-servers": "В профиле нет серверов: добавьте узлы на вкладке «Серверы» или обновите подборку.",
  "mesh-no-chain-entries":
    "Нет цепочечных входов: нужны TCP-протоколы (VLESS Reality/WS, Trojan, Shadowsocks, SOCKS5, HTTP).",
  "mesh-no-geo-groups":
    "Нет стран с доступными geoip-базами: группы выходов не созданы, работает только глобальный пул.",
  "mesh-empty": "Меш не построен: не удалось собрать ни одного пути.",
};

const CAP_FIELDS: {
  key: "max_country_groups" | "max_paths_per_country" | "max_entries" | "max_global_paths";
  label: string;
  hint: string;
  min: number;
  max: number;
}[] = [
  { key: "max_country_groups", label: "Страновых групп", hint: "Сколько страновых выходов создавать", min: 1, max: 40 },
  { key: "max_paths_per_country", label: "Путей на страну", hint: "Прямые и цепочечные пути в одной стране", min: 1, max: 6 },
  { key: "max_entries", label: "Входов (entry)", hint: "Быстрые цепочечные узлы рядом с вами", min: 1, max: 10 },
  { key: "max_global_paths", label: "Глобальных путей", hint: "Размер резервного пула mesh-auto-out", min: 1, max: 24 },
];

function warningText(code: string): string {
  return WARNING_TEXT[code] ?? `Предупреждение планировщика: ${code}`;
}

function Switch(props: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  description?: string;
  disabled?: boolean;
  labelledBy?: string;
}) {
  const { checked, onChange, label, description, disabled, labelledBy } = props;
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={labelledBy ? undefined : label}
      aria-labelledby={labelledBy}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rs-accent focus-visible:ring-offset-1 focus-visible:ring-offset-rs-surface disabled:opacity-50 ${
        checked ? "border-rs-accent bg-rs-accent/80" : "border-rs-border bg-rs-elevated"
      }`}
    >
      <span
        aria-hidden="true"
        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition-transform ${
          checked ? "translate-x-[18px]" : "translate-x-[3px]"
        }`}
      />
      {description ? <span className="sr-only">{description}</span> : null}
    </button>
  );
}

function StatTile(props: { value: string | number; label: string; sub?: string; accent?: boolean }) {
  return (
    <div className="rounded-xl border border-rs-border/70 bg-rs-elevated/60 px-2.5 py-2">
      <div className={`text-base font-bold leading-tight ${props.accent ? "text-rs-accent" : "text-rs-text"}`}>
        {props.value}
      </div>
      <div className="text-[9px] font-medium uppercase tracking-wide text-rs-muted">{props.label}</div>
      {props.sub ? <div className="mt-0.5 truncate text-[9px] text-rs-muted/80">{props.sub}</div> : null}
    </div>
  );
}

function NodeChip(props: {
  flag: string;
  title: string;
  subtitle?: string;
  latency?: number | null;
  tone?: "entry" | "exit";
}) {
  const latency =
    typeof props.latency === "number" && props.latency > 0 ? `${Math.round(props.latency)} мс` : "RTT —";
  return (
    <div
      className={`flex min-w-0 flex-1 items-center gap-2 rounded-xl border px-2.5 py-2 ${
        props.tone === "entry"
          ? "border-sky-400/30 bg-sky-400/10"
          : props.tone === "exit"
            ? "border-emerald-400/30 bg-emerald-400/10"
            : "border-rs-border/70 bg-rs-elevated/60"
      }`}
    >
      <span className="text-lg leading-none" aria-hidden="true">
        {props.flag}
      </span>
      <div className="min-w-0 flex-1">
        <div className="truncate text-[11px] font-semibold text-rs-text" title={props.title}>
          {props.title}
        </div>
        <div className="truncate text-[9px] text-rs-muted">
          {props.subtitle ? `${props.subtitle} · ` : ""}
          {latency}
        </div>
      </div>
    </div>
  );
}

export function MeshTab(props: {
  profile: ProfileForm;
  overview: MeshOverview | null;
  busy: boolean;
  status: TunnelStatus;
  clashProxies: ClashProxyState;
  health: HealthItem[];
  quickProbe: QuickProbeResult | null;
  probing: boolean;
  onToggleEnabled: (enabled: boolean) => void;
  onApplySettings: (settings: MeshSettings) => void;
  onRefresh: () => void;
  onToggleTunnel: () => void;
  onRunHealth: () => void;
}) {
  const { profile, overview, busy, status, clashProxies, health, quickProbe, probing } = props;
  const plan = overview?.plan ?? null;
  const settings: MeshSettings = overview?.settings ?? profile.mesh;

  // Local draft for the numeric/secondary toggles; synced only when the persisted
  // settings signature actually changes (overview refreshes every few seconds).
  const settingsSignature = JSON.stringify(settings);
  const [draft, setDraft] = useState<MeshSettings>(settings);
  useEffect(() => {
    setDraft(settings);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settingsSignature]);

  const dirty = useMemo(() => JSON.stringify(draft) !== settingsSignature, [draft, settingsSignature]);

  const pathByTag = useMemo(() => {
    const map = new Map<string, MeshPath>();
    for (const path of plan?.paths ?? []) map.set(path.outbound_tag, path);
    return map;
  }, [plan]);

  const resolveNode = (tag: string | null | undefined) =>
    tag ? profile.custom_servers.find((n) => customTag(n.id) === tag) ?? null : null;

  const featured: MeshPath | null = useMemo(() => {
    const paths = plan?.paths ?? [];
    return paths.find((p) => p.kind === "chain") ?? paths[0] ?? null;
  }, [plan]);

  const running = status.running;
  const hasClashData = Boolean(
    clashProxies.primary_now ||
      clashProxies.non_worker_now ||
      clashProxies.mesh_auto_now ||
      clashProxies.mesh_group_now ||
      clashProxies.mesh_path_now ||
      clashProxies.claude_now,
  );
  const meshActive = running && settings.enabled && Boolean(clashProxies.mesh_auto_now);
  const meshLoading = running && settings.enabled && !meshActive && !hasClashData;
  const activeTag = clashProxies.mesh_path_now || clashProxies.mesh_auto_now || "";
  const activeInfo = meshActive ? describeMeshPath(activeTag, profile, plan) : null;
  const activePath = activeInfo?.path ?? (meshActive ? pathByTag.get(activeTag) ?? null : null);
  const shownPath = activePath ?? featured;

  const plannedEntryTag = featured?.entry_tag ?? plan?.entry_tags[0] ?? null;
  const plannedExitTag =
    featured?.exit_tag ?? plan?.country_groups[0]?.path_tags[0] ?? plan?.paths[0]?.exit_tag ?? null;
  const entryTag = activePath ? activePath.entry_tag : plannedEntryTag;
  const exitTag = activePath ? activePath.exit_tag : plannedExitTag;
  const entryNode = resolveNode(entryTag);
  const exitNode = resolveNode(exitTag);
  const exitGroup =
    plan?.country_groups.find((g) => g.path_tags.includes(exitTag ?? "")) ?? plan?.country_groups[0] ?? null;

  const exitCode = activePath?.country_code || exitGroup?.country_code || exitNode?.country_code || exitNode?.region || "";
  const entryCode = entryNode?.country_code || entryNode?.region || "";
  const chainCount = plan?.paths.filter((p) => p.kind === "chain").length ?? 0;
  const pathCount = plan?.paths.length ?? 0;
  const countryCount = plan?.country_groups.length ?? 0;
  const usable = plan?.usable_nodes ?? 0;
  const totalCandidates = plan?.total_candidates ?? profile.custom_servers.length;
  const hasNodes = totalCandidates > 0 || profile.custom_servers.length > 0;
  const greenCount = health.filter((h) => h.status === "GREEN").length;

  const phase = busy
    ? "Выполняется…"
    : !running
      ? settings.enabled
        ? "Туннель не запущен · показан план меша"
        : "Mesh выключен · туннель не запущен"
      : meshActive
        ? `MeshVPN активен${activeInfo ? ` · ${activeInfo.label}` : ""}${activeInfo?.countryCode ? ` (${activeInfo.countryCode})` : ""}`
        : meshLoading
          ? "Определение топологии…"
          : settings.enabled
            ? "Туннель запущен без mesh-групп — нажмите СТОП и СТАРТ"
            : `VPN-режим (Mesh выключен) · ${clashProxies.primary_now || status.active_channel}`;
  const phaseTone = busy
    ? "bg-rs-yellow/15 text-rs-yellow"
    : !running
      ? "bg-rs-elevated text-rs-muted"
      : meshActive
        ? "bg-rs-green/15 text-rs-green"
        : meshLoading
          ? "bg-rs-elevated text-rs-muted"
          : settings.enabled
            ? "bg-rs-yellow/15 text-rs-yellow"
            : "bg-rs-accent/15 text-rs-accent";
  const phaseDot = busy
    ? "bg-rs-yellow"
    : !running
      ? "bg-rs-muted"
      : meshActive
        ? "bg-rs-green"
        : meshLoading
          ? "bg-rs-muted"
          : settings.enabled
            ? "bg-rs-yellow"
            : "bg-rs-accent";
  const topologyHint = !running
    ? "Туннель не запущен — показан план маршрута. Нажмите «Подключить туннель»."
    : meshActive
      ? null
      : settings.enabled
        ? "Запущенный конфиг собран без mesh-групп: остановите и запустите туннель заново (или «Обновить и построить меш»)."
        : "Туннель работает в обычном VPN-режиме (один узел). Включите MeshVPN и переподключитесь.";

  const updateDraft = (patch: Partial<MeshSettings>) => setDraft((prev) => ({ ...prev, ...patch }));

  return (
    <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5 text-[11px]">
      {/* Header */}
      <section className="rs-card space-y-2.5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold tracking-tight text-rs-text">MeshVPN</h2>
              <span className="rounded-full border border-rs-accent/40 bg-rs-accent/10 px-1.5 py-px text-[9px] font-semibold uppercase tracking-wider text-rs-accent">
                SmartRoute
              </span>
            </div>
            <p className="mt-0.5 text-[10px] leading-snug text-rs-muted">
              Вход рядом с вами · выход рядом с сайтом. Автоматические цепочки вход→выход и страновые группы.
            </p>
          </div>
          <Switch
            checked={settings.enabled}
            onChange={props.onToggleEnabled}
            label="Включить MeshVPN"
            description="Главный переключатель MeshVPN"
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span role="status" aria-live="polite" className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[10px] font-medium ${phaseTone}`}>
            <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${phaseDot}`} />
            {phase}
          </span>
          <div className="ml-auto flex items-center gap-1.5">
            <button
              type="button"
              onClick={props.onToggleTunnel}
              disabled={busy}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-1 text-[10px] font-semibold transition disabled:opacity-50 ${
                running
                  ? "border-rs-red/50 bg-rs-red/15 text-rs-red hover:bg-rs-red/25"
                  : "border-rs-green/50 bg-rs-green/15 text-rs-green hover:bg-rs-green/25"
              }`}
            >
              {running ? "Остановить" : "Подключить"}
            </button>
            <button
              type="button"
              onClick={props.onRefresh}
              disabled={busy}
              className="rs-btn-primary inline-flex items-center gap-1.5 py-1 text-[10px]"
            >
              {busy ? (
                <svg className="h-3 w-3 animate-spin" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" className="opacity-25" />
                  <path d="M22 12a10 10 0 0 0-10-10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
                </svg>
              ) : (
                <svg className="h-3 w-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2} aria-hidden="true">
                  <path d="M21 12a9 9 0 1 1-2.64-6.36" strokeLinecap="round" />
                  <path d="M21 3v6h-6" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              )}
              Обновить и построить меш
            </button>
          </div>
        </div>
        {plan?.warnings.length ? (
          <div role="alert" className="space-y-1 rounded-xl border border-rs-yellow/40 bg-rs-yellow/10 p-2">
            {plan.warnings.map((w) => (
              <p key={w} className="flex gap-1.5 text-[10px] leading-snug text-rs-yellow">
                <span aria-hidden="true">⚠</span>
                <span>{warningText(w)}</span>
              </p>
            ))}
          </div>
        ) : null}
      </section>

      {/* Светофор сервисов: всегда под рукой на вкладке Меш */}
      <section className="rs-card space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-xs font-semibold text-rs-text">Светофор сервисов</h3>
          <div className="flex items-center gap-1.5">
            {health.length > 0 && (
              <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${greenCount >= 5 ? "bg-rs-green/15 text-rs-green" : "bg-rs-yellow/15 text-rs-yellow"}`}>
                {greenCount}/{health.length}
              </span>
            )}
            <button type="button" onClick={props.onRunHealth} disabled={busy || probing} className="rs-btn py-0.5 text-[9px]">
              {probing ? "Проверка…" : "Проверить"}
            </button>
          </div>
        </div>
        {quickProbe && (
          <p className={`font-mono text-[10px] ${quickProbe.ok ? "text-rs-green" : "text-rs-red"}`}>
            {quickProbe.ok ? `Выход: ${quickProbe.exit_ip ?? "OK"} · ${quickProbe.latency_ms} мс` : quickProbe.detail}
          </p>
        )}
        {health.length === 0 ? (
          <p className="text-[10px] leading-snug text-rs-muted">
            Нажмите «Проверить»: Telegram, Gemini, Antigravity, ChatGPT, Claude, Hugging Face, Perplexity и Discord.
            После подключения проверка запускается автоматически.
          </p>
        ) : (
          <div className="grid grid-cols-2 gap-1.5 min-[520px]:grid-cols-4">
            {health.map((item) => {
              const color =
                item.status === "GREEN"
                  ? "text-rs-green border-rs-green/25"
                  : item.status === "YELLOW"
                    ? "text-rs-yellow border-rs-yellow/25"
                    : "text-rs-red border-rs-red/25";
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
      </section>

      {/* Empty state */}
      {!hasNodes && (
        <section className="rs-card flex flex-col items-center gap-2 py-5 text-center">
          <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-rs-accent/15 text-rs-accent">
            <svg className="h-6 w-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} aria-hidden="true">
              <circle cx="12" cy="12" r="9" />
              <path d="M3 12h18M12 3c2.5 2.6 2.5 15.4 0 18M12 3c-2.5 2.6-2.5 15.4 0 18" />
            </svg>
          </div>
          <h3 className="text-xs font-semibold text-rs-text">Пул серверов пуст</h3>
          <p className="max-w-[300px] text-[10px] leading-snug text-rs-muted">
            MeshVPN строится из проверенных узлов. Запустите подборку живых серверов — после глубокой проверки меш
            соберётся автоматически.
          </p>
          <button type="button" onClick={props.onRefresh} disabled={busy} className="rs-btn-primary mt-1 text-[10px]">
            {busy ? "Подбор и проверка…" : "Обновить и построить меш"}
          </button>
        </section>
      )}

      {/* Topology */}
      {hasNodes && (
        <section className="rs-card space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-semibold text-rs-text">
              {meshActive ? "Активный маршрут MeshVPN" : "План маршрута (не активен)"}
            </h3>
            <span
              className={`rounded-md px-1.5 py-0.5 text-[9px] font-semibold ${
                meshActive ? "bg-rs-green/15 text-rs-green" : "bg-rs-elevated text-rs-accent"
              }`}
            >
              {shownPath?.kind === "chain" ? "2 hops · вход→выход" : "1 hop · прямой"}
            </span>
          </div>
          {topologyHint && (
            <p className="rounded-lg border border-rs-border/70 bg-rs-elevated/60 px-2 py-1 text-[10px] leading-snug text-rs-muted">
              {topologyHint}
            </p>
          )}
          <div className="flex flex-wrap items-stretch gap-1.5">
            <NodeChip
              tone="entry"
              flag={regionFlag(entryCode)}
              title={entryNode?.name ?? entryTag ?? "Вход не выбран"}
              subtitle={entryNode ? `Вход · ${entryCode || "—"}` : "Вход"}
              latency={entryNode?.last_latency_ms ?? shownPath?.estimated_rtt_ms}
            />
            <div className="flex items-center justify-center px-0.5 text-rs-accent" aria-hidden="true">
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2}>
                <path d="M5 12h14M13 6l6 6-6 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <div className="flex min-w-[84px] flex-col items-center justify-center gap-0.5 rounded-xl border border-rs-accent/40 bg-rs-accent/15 px-2.5 py-2">
              <span className="text-[11px] font-bold tracking-widest text-rs-accent">MESH</span>
              <span className="text-[8px] uppercase tracking-wide text-rs-muted">SmartRoute</span>
            </div>
            <div className="flex items-center justify-center px-0.5 text-rs-accent" aria-hidden="true">
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2}>
                <path d="M5 12h14M13 6l6 6-6 6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <NodeChip
              tone="exit"
              flag={regionFlag(exitCode)}
              title={exitNode?.name ?? exitGroup?.country_name ?? exitTag ?? "Выход не выбран"}
              subtitle={`Выход · ${exitGroup?.country_name ?? (exitCode || "—")}`}
              latency={exitNode?.last_latency_ms ?? shownPath?.estimated_rtt_ms}
            />
            <div className="flex items-center justify-center px-0.5 text-rs-muted" aria-hidden="true">
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}>
                <circle cx="12" cy="12" r="9" />
                <path d="M3 12h18M12 3c2.5 2.6 2.5 15.4 0 18M12 3c-2.5 2.6-2.5 15.4 0 18" />
              </svg>
            </div>
            <NodeChip flag="🌐" title="Сайт" subtitle="Назначение" latency={null} />
          </div>
          {shownPath?.kind === "chain" && shownPath.estimated_rtt_ms > 0 && (
            <p className="text-[9px] text-rs-muted">
              Оценка RTT цепочки: {shownPath.estimated_rtt_ms} мс (сумма замеров входа и выхода).
            </p>
          )}
        </section>
      )}

      {/* Stats */}
      <section className="grid grid-cols-2 gap-1.5 min-[520px]:grid-cols-4">
        <StatTile value={usable} label="Туннелей" sub={`${totalCandidates} в пуле`} accent={usable > 0} />
        <StatTile value={countryCount} label="Стран" sub="выходные группы" />
        <StatTile value={chainCount} label="Цепочек" sub="вход→выход" />
        <StatTile value={pathCount} label="Путей" sub="всего в меше" />
      </section>

      {/* Country grid */}
      {plan && plan.country_groups.length > 0 && (
        <section className="rs-card space-y-2">
          <h3 className="text-xs font-semibold text-rs-text">Страновые выходы</h3>
          <div className="grid grid-cols-1 gap-1.5 min-[520px]:grid-cols-2">
            {plan.country_groups.map((group) => {
              const chains = group.path_tags.filter((t) => pathByTag.get(t)?.kind === "chain").length;
              const directs = group.path_tags.length - chains;
              return (
                <article
                  key={group.group_tag}
                  className="rounded-xl border border-rs-border/70 bg-rs-elevated/50 p-2 transition hover:border-rs-accent/50"
                >
                  <div className="flex items-center gap-2">
                    <span className="text-xl leading-none" aria-hidden="true">
                      {regionFlag(group.country_code)}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[11px] font-semibold text-rs-text">{group.country_name}</div>
                      <div className="font-mono text-[9px] text-rs-muted">{group.group_tag}</div>
                    </div>
                    <span className="rounded-md bg-rs-surface px-1.5 py-0.5 text-[9px] font-semibold text-rs-muted">
                      ×{group.exit_count}
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1">
                    <span className="rounded bg-rs-accent/15 px-1.5 py-px text-[9px] font-semibold text-rs-accent">
                      {group.path_tags.length} пут.
                    </span>
                    {chains > 0 && (
                      <span className="rounded bg-violet-400/15 px-1.5 py-px text-[9px] font-semibold text-violet-300">
                        CHAIN ×{chains}
                      </span>
                    )}
                    {directs > 0 && (
                      <span className="rounded bg-rs-green/15 px-1.5 py-px text-[9px] font-semibold text-rs-green">
                        DIRECT ×{directs}
                      </span>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        </section>
      )}

      {/* Entries */}
      {plan && plan.entry_tags.length > 0 && (
        <section className="rs-card space-y-1.5">
          <h3 className="text-xs font-semibold text-rs-text">Быстрые входы</h3>
          <ul className="space-y-1">
            {plan.entry_tags.map((tag, index) => {
              const node = resolveNode(tag);
              const code = node?.country_code ?? node?.region ?? "";
              const latency = node?.last_latency_ms ?? 0;
              return (
                <li
                  key={tag}
                  className="flex items-center gap-2 rounded-lg border border-rs-border/60 bg-rs-elevated/40 px-2 py-1"
                >
                  <span className="w-4 text-center text-[9px] font-bold text-rs-muted">{index + 1}</span>
                  <span aria-hidden="true">{regionFlag(code)}</span>
                  <span className="min-w-0 flex-1 truncate text-[10px] text-rs-text">{node?.name ?? tag}</span>
                  <span className="font-mono text-[9px] text-rs-muted">
                    {latency > 0 ? `${latency} мс` : "—"}
                  </span>
                </li>
              );
            })}
          </ul>
        </section>
      )}

      {/* Settings */}
      <section className="rs-card space-y-2.5">
        <h3 className="text-xs font-semibold text-rs-text">Параметры SmartRoute</h3>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between gap-3">
            <div id="mesh-smart-exit-label" className="text-[10px] text-rs-text">
              Умный выход по стране сайта
              <span className="block text-[9px] font-normal text-rs-muted">
                GeoIP базы направляют трафик в страну назначения
              </span>
            </div>
            <Switch
              checked={draft.smart_exit}
              onChange={(v) => updateDraft({ smart_exit: v })}
              labelledBy="mesh-smart-exit-label"
            />
          </div>
          <div className="flex items-center justify-between gap-3">
            <div id="mesh-multi-hop-label" className="text-[10px] text-rs-text">
              Двуххопные цепочки вход→выход
              <span className="block text-[9px] font-normal text-rs-muted">
                Выход через быстрый вход рядом с вами
              </span>
            </div>
            <Switch
              checked={draft.multi_hop}
              onChange={(v) => updateDraft({ multi_hop: v })}
              labelledBy="mesh-multi-hop-label"
            />
          </div>
          <div className="flex items-center justify-between gap-3">
            <div id="mesh-auto-refresh-label" className="text-[10px] text-rs-text">
              Автообновление пула
              <span className="block text-[9px] font-normal text-rs-muted">
                Пересобирать меш после обновления подписок и проверки
              </span>
            </div>
            <Switch
              checked={draft.auto_refresh}
              onChange={(v) => updateDraft({ auto_refresh: v })}
              labelledBy="mesh-auto-refresh-label"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-2 min-[520px]:grid-cols-2">
          {CAP_FIELDS.map((field) => (
            <div key={field.key} className="space-y-1 rounded-xl border border-rs-border/60 bg-rs-elevated/40 p-2">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor={`mesh-cap-${field.key}`} className="text-[10px] font-medium text-rs-text">
                  {field.label}
                </label>
                <output
                  htmlFor={`mesh-cap-${field.key}`}
                  className="min-w-[26px] rounded-md bg-rs-accent/15 px-1.5 py-px text-center font-mono text-[10px] font-bold text-rs-accent"
                >
                  {draft[field.key]}
                </output>
              </div>
              <input
                id={`mesh-cap-${field.key}`}
                type="range"
                min={field.min}
                max={field.max}
                step={1}
                value={draft[field.key]}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, [field.key]: Number(e.target.value) }))
                }
                className="h-1.5 w-full cursor-pointer appearance-none rounded-full bg-rs-border accent-sky-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rs-accent"
                aria-valuetext={`${draft[field.key]} из ${field.max}`}
              />
              <p className="text-[9px] leading-tight text-rs-muted">{field.hint}</p>
            </div>
          ))}
        </div>

        <div className="flex items-center justify-between gap-2 pt-0.5">
          <p className="text-[9px] text-rs-muted">
            {dirty ? "Есть неприменённые изменения." : "Настройки сохранены."}
            {settings.enabled ? " Смена параметров перезапускает активный туннель." : ""}
          </p>
          <button
            type="button"
            className="rs-btn shrink-0 text-[10px]"
            disabled={busy || !dirty}
            onClick={() => props.onApplySettings(draft)}
          >
            Применить
          </button>
        </div>
      </section>
    </div>
  );
}
