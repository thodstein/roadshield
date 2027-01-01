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
import { Icon } from "./icons";
import { Badge, Button, Card, EmptyState, Metric, StatusDot, ToggleRow, cx, healthTone, formatLatency } from "./ui";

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

type Tone = "neutral" | "ok" | "warn" | "accent";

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
      className={cx(
        "flex min-w-0 flex-1 items-center gap-2.5 rounded-xl border px-3 py-2.5",
        props.tone === "entry" && "border-[rgb(var(--rs-accent)/0.32)] bg-[rgb(var(--rs-accent)/0.08)]",
        props.tone === "exit" && "border-[rgb(var(--ok)/0.32)] bg-[rgb(var(--ok)/0.08)]",
        !props.tone && "border-[rgb(var(--rs-border)/0.8)] bg-[rgb(var(--rs-elevated)/0.5)]",
      )}
    >
      <span className="text-[20px] leading-none" aria-hidden="true">
        {props.flag}
      </span>
      <div className="min-w-0 flex-1">
        <div className="truncate text-[12px] font-bold" title={props.title}>
          {props.title}
        </div>
        <div className="truncate text-[10px] text-[rgb(var(--rs-muted))]">
          {props.subtitle ? `${props.subtitle} · ` : ""}
          <span className="tnum">{latency}</span>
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

  const phaseTone: Tone = busy
    ? "warn"
    : !running
      ? "neutral"
      : meshActive
        ? "ok"
        : meshLoading
          ? "neutral"
          : settings.enabled
            ? "warn"
            : "accent";

  const topologyHint = !running
    ? "Туннель не запущен — показан план маршрута. Нажмите «Подключить туннель»."
    : meshActive
      ? null
      : settings.enabled
        ? "Запущенный конфиг собран без mesh-групп: остановите и запустите туннель заново (или «Обновить и построить меш»)."
        : "Туннель работает в обычном VPN-режиме (один узел). Включите MeshVPN и переподключитесь.";

  const updateDraft = (patch: Partial<MeshSettings>) => setDraft((prev) => ({ ...prev, ...patch }));

  const pillToneClass =
    phaseTone === "ok"
      ? "pill-ok"
      : phaseTone === "warn"
        ? "pill-warn"
        : phaseTone === "accent"
          ? "pill-accent"
          : "";

  return (
    <div className="stack">
      {/* --------------------------------- Header --------------------------------- */}
      <Card>
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-[17px] font-extrabold tracking-tight">MeshVPN</h2>
              <Badge tone="accent">SmartRoute</Badge>
            </div>
            <p className="mt-1 max-w-[560px] text-[11.5px] leading-relaxed text-[rgb(var(--rs-muted))]">
              Вход рядом с вами · выход рядом с сайтом. Автоматические цепочки вход→выход и страновые группы на базе
              geoip.
            </p>
          </div>
          <div className="flex flex-none flex-col items-center gap-1.5">
            <StatusDot tone={settings.enabled ? "accent" : "neutral"} pulse={busy} />
            <ToggleRow
              title={<span className="sr-only">Включить MeshVPN</span>}
              checked={settings.enabled}
              onChange={props.onToggleEnabled}
            />
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span role="status" aria-live="polite" className={cx("pill", pillToneClass)}>
            <StatusDot tone={phaseTone} pulse={busy || meshLoading} />
            <span className="truncate">{phase}</span>
          </span>
          <div className="ml-auto flex items-center gap-2">
            <Button
              size="sm"
              variant={running ? "danger" : "success"}
              icon={running ? "stop" : "play"}
              onClick={props.onToggleTunnel}
              disabled={busy}
            >
              {running ? "Остановить" : "Подключить"}
            </Button>
            <Button size="sm" variant="primary" icon="refresh" loading={busy} onClick={props.onRefresh}>
              Обновить и построить меш
            </Button>
          </div>
        </div>

        {plan?.warnings.length ? (
          <div role="alert" className="banner banner-warn mt-3 !items-start">
            <Icon name="alert" size={16} className="mt-px flex-none" />
            <div className="flex flex-col gap-1">
              {plan.warnings.map((w) => (
                <p key={w} className="text-[11px] leading-snug">
                  {warningText(w)}
                </p>
              ))}
            </div>
          </div>
        ) : null}
      </Card>

      {/* ------------------------------- Health ---------------------------------- */}
      <Card
        icon="activity"
        title="Светофор сервисов"
        action={
          <div className="flex items-center gap-2">
            {health.length > 0 && <Badge tone={greenCount >= 5 ? "ok" : "warn"}>{greenCount}/{health.length}</Badge>}
            <Button size="xs" icon="activity" loading={probing} disabled={busy || probing} onClick={props.onRunHealth}>
              Проверить
            </Button>
          </div>
        }
      >
        {quickProbe && (
          <p className={cx("tnum mb-2 font-mono text-[11px]", quickProbe.ok ? "t-ok" : "t-danger")}>
            {quickProbe.ok ? `Выход: ${quickProbe.exit_ip ?? "OK"} · ${quickProbe.latency_ms} мс` : quickProbe.detail}
          </p>
        )}
        {health.length === 0 ? (
          <p className="text-[11.5px] leading-relaxed text-[rgb(var(--rs-muted))]">
            Нажмите «Проверить»: Telegram, Gemini, Antigravity, ChatGPT, Claude, Hugging Face, Perplexity и Discord.
            После подключения проверка запускается автоматически.
          </p>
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
                    <p className="truncate text-[10.5px] font-bold">{item.service}</p>
                    <p className="tnum font-mono text-[9px] text-[rgb(var(--rs-muted))]">{formatLatency(item.latency_ms)}</p>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* ------------------------------- Empty ------------------------------------ */}
      {!hasNodes && (
        <EmptyState
          icon="mesh"
          title="Пул серверов пуст"
          body="MeshVPN строится из проверенных узлов. Запустите подборку живых серверов — после глубокой проверки меш соберётся автоматически."
          action={
            <Button variant="primary" size="sm" icon="refresh" loading={busy} onClick={props.onRefresh}>
              {busy ? "Подбор и проверка…" : "Обновить и построить меш"}
            </Button>
          }
        />
      )}

      {/* ------------------------------ Topology ---------------------------------- */}
      {hasNodes && (
        <Card
          icon="network"
          title={meshActive ? "Активный маршрут MeshVPN" : "План маршрута (не активен)"}
          action={<Badge tone={shownPath?.kind === "chain" ? "accent" : "neutral"}>{shownPath?.kind === "chain" ? "2 hops · вход→выход" : "1 hop · прямой"}</Badge>}
        >
          {topologyHint && (
            <p className="mb-3 rounded-xl border border-[rgb(var(--rs-border)/0.8)] bg-[rgb(var(--rs-elevated)/0.55)] px-3 py-2 text-[11px] leading-relaxed text-[rgb(var(--rs-muted))]">
              {topologyHint}
            </p>
          )}
          <div className="flex flex-wrap items-stretch gap-2">
            <NodeChip
              tone="entry"
              flag={regionFlag(entryCode)}
              title={entryNode?.name ?? entryTag ?? "Вход не выбран"}
              subtitle={entryNode ? `Вход · ${entryCode || "—"}` : "Вход"}
              latency={entryNode?.last_latency_ms ?? shownPath?.estimated_rtt_ms}
            />
            <div className="flex items-center justify-center px-0.5 text-[rgb(var(--rs-accent))]" aria-hidden="true">
              <Icon name="arrow-right" size={18} />
            </div>
            <div className="flex min-w-[86px] flex-col items-center justify-center gap-0.5 rounded-xl border border-[rgb(var(--rs-accent)/0.4)] bg-[rgb(var(--rs-accent)/0.12)] px-3 py-2">
              <span className="text-[11px] font-extrabold tracking-[0.2em] t-accent">MESH</span>
              <span className="text-[8.5px] uppercase tracking-wide text-[rgb(var(--rs-muted))]">SmartRoute</span>
            </div>
            <div className="flex items-center justify-center px-0.5 text-[rgb(var(--rs-accent))]" aria-hidden="true">
              <Icon name="arrow-right" size={18} />
            </div>
            <NodeChip
              tone="exit"
              flag={regionFlag(exitCode)}
              title={exitNode?.name ?? exitGroup?.country_name ?? exitTag ?? "Выход не выбран"}
              subtitle={`Выход · ${exitGroup?.country_name ?? (exitCode || "—")}`}
              latency={exitNode?.last_latency_ms ?? shownPath?.estimated_rtt_ms}
            />
            <div className="flex items-center justify-center px-0.5 text-[rgb(var(--rs-muted))]" aria-hidden="true">
              <Icon name="globe" size={18} />
            </div>
            <NodeChip flag="🌐" title="Сайт" subtitle="Назначение" latency={null} />
          </div>
          {shownPath?.kind === "chain" && shownPath.estimated_rtt_ms > 0 && (
            <p className="tnum mt-2.5 text-[10.5px] text-[rgb(var(--rs-muted))]">
              Оценка RTT цепочки: {shownPath.estimated_rtt_ms} мс (сумма замеров входа и выхода).
            </p>
          )}
        </Card>
      )}

      {/* -------------------------------- Stats ----------------------------------- */}
      <div className="grid grid-cols-2 gap-2.5 min-[560px]:grid-cols-4">
        <Metric label="Туннелей" value={usable} sub={`${totalCandidates} в пуле`} accent={usable > 0} />
        <Metric label="Стран" value={countryCount} sub="выходные группы" />
        <Metric label="Цепочек" value={chainCount} sub="вход→выход" />
        <Metric label="Путей" value={pathCount} sub="всего в меше" />
      </div>

      {/* ----------------------------- Country grid ------------------------------- */}
      {plan && plan.country_groups.length > 0 && (
        <Card icon="globe" title="Страновые выходы">
          <div className="grid grid-cols-1 gap-2.5 min-[560px]:grid-cols-2">
            {plan.country_groups.map((group) => {
              const chains = group.path_tags.filter((t) => pathByTag.get(t)?.kind === "chain").length;
              const directs = group.path_tags.length - chains;
              return (
                <article
                  key={group.group_tag}
                  className="rounded-xl border border-[rgb(var(--rs-border)/0.75)] bg-[rgb(var(--rs-elevated)/0.42)] p-3 transition hover:border-[rgb(var(--rs-accent)/0.45)]"
                >
                  <div className="flex items-center gap-2.5">
                    <span className="text-[22px] leading-none" aria-hidden="true">
                      {regionFlag(group.country_code)}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[12.5px] font-bold">{group.country_name}</div>
                      <div className="tnum truncate font-mono text-[9px] text-[rgb(var(--rs-muted))]">{group.group_tag}</div>
                    </div>
                    <Badge tone="neutral">×{group.exit_count}</Badge>
                  </div>
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <Badge tone="accent">{group.path_tags.length} пут.</Badge>
                    {chains > 0 && <Badge tone="violet">CHAIN ×{chains}</Badge>}
                    {directs > 0 && <Badge tone="ok">DIRECT ×{directs}</Badge>}
                  </div>
                </article>
              );
            })}
          </div>
        </Card>
      )}

      {/* -------------------------------- Entries --------------------------------- */}
      {plan && plan.entry_tags.length > 0 && (
        <Card icon="server" title="Быстрые входы">
          <ul className="flex flex-col gap-1.5">
            {plan.entry_tags.map((tag, index) => {
              const node = resolveNode(tag);
              const code = node?.country_code ?? node?.region ?? "";
              const latency = node?.last_latency_ms ?? 0;
              return (
                <li key={tag} className="list-row !py-2">
                  <span className="tnum w-5 flex-none text-center text-[10px] font-bold text-[rgb(var(--rs-muted))]">{index + 1}</span>
                  <span aria-hidden="true" className="text-[15px]">
                    {regionFlag(code)}
                  </span>
                  <span className="min-w-0 flex-1 truncate text-[11.5px]">{node?.name ?? tag}</span>
                  <span className="tnum flex-none font-mono text-[10px] text-[rgb(var(--rs-muted))]">
                    {latency > 0 ? `${latency} мс` : "—"}
                  </span>
                </li>
              );
            })}
          </ul>
        </Card>
      )}

      {/* ------------------------------- Settings --------------------------------- */}
      <Card icon="settings" title="Параметры SmartRoute">
        <div className="flex flex-col">
          <ToggleRow
            title="Умный выход по стране сайта"
            subtitle="GeoIP базы направляют трафик в страну назначения"
            checked={draft.smart_exit}
            onChange={(v) => updateDraft({ smart_exit: v })}
          />
          <ToggleRow
            title="Двуххопные цепочки вход→выход"
            subtitle="Выход через быстрый вход рядом с вами"
            checked={draft.multi_hop}
            onChange={(v) => updateDraft({ multi_hop: v })}
          />
          <ToggleRow
            title="Автообновление пула"
            subtitle="Пересобирать меш после обновления подписок и проверки"
            checked={draft.auto_refresh}
            onChange={(v) => updateDraft({ auto_refresh: v })}
          />
        </div>

        <div className="mt-3 grid grid-cols-1 gap-2.5 min-[560px]:grid-cols-2">
          {CAP_FIELDS.map((field) => (
            <div key={field.key} className="card-inset !p-3">
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <label htmlFor={`mesh-cap-${field.key}`} className="text-[11.5px] font-bold">
                  {field.label}
                </label>
                <output
                  htmlFor={`mesh-cap-${field.key}`}
                  className="tnum min-w-[30px] rounded-md bg-[rgb(var(--rs-accent)/0.15)] px-1.5 py-0.5 text-center font-mono text-[11px] font-bold t-accent"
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
                onChange={(e) => setDraft((prev) => ({ ...prev, [field.key]: Number(e.target.value) }))}
                className="h-1.5 w-full cursor-pointer"
                aria-valuetext={`${draft[field.key]} из ${field.max}`}
              />
              <p className="mt-1 text-[10px] leading-tight text-[rgb(var(--rs-muted))]">{field.hint}</p>
            </div>
          ))}
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[rgb(var(--rs-border)/0.7)] pt-3">
          <p className="text-[10.5px] text-[rgb(var(--rs-muted))]">
            {dirty ? "Есть неприменённые изменения." : "Настройки сохранены."}
            {settings.enabled ? " Смена параметров перезапускает активный туннель." : ""}
          </p>
          <Button size="sm" variant="primary" disabled={busy || !dirty} onClick={() => props.onApplySettings(draft)}>
            Применить
          </Button>
        </div>
      </Card>
    </div>
  );
}
