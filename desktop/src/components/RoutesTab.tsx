import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { LiveConnection, ProfileForm, SiteTroubleshootResult, SrsResult } from "../types";
import { customTag, formatBytes, regionFlag } from "../utils";
import { Icon } from "./icons";
import { Badge, Button, Card, EmptyState, IconButton, ToggleRow, cx } from "./ui";

const QUICK_FLOW_AG_DOMAINS = [
  "lh3.googleusercontent.com",
  "storage.googleapis.com",
  "accounts.google.com",
  "oauth2.googleapis.com",
  "cloudcode-pa.googleapis.com",
  "daily-cloudcode-pa.googleapis.com",
];

const CHANNEL_FIELDS = [
  { field: "telegram_channel", label: "Telegram", allowPrimary: true, youtube: false },
  { field: "claude_channel", label: "Claude (fail-closed)", allowPrimary: false, youtube: false },
  { field: "ai_general_channel", label: "ChatGPT / Gemini", allowPrimary: true, youtube: false },
  { field: "huggingface_channel", label: "Hugging Face", allowPrimary: true, youtube: false },
  { field: "youtube_channel", label: "YouTube (без Worker)", allowPrimary: false, youtube: true },
] as const;

export function RoutesTab(props: {
  profile: ProfileForm;
  busy: boolean;
  connections: LiveConnection[];
  srs: SrsResult | null;
  newDomain: string;
  setNewDomain: (v: string) => void;
  newDomainRoute: "PROXY" | "DIRECT";
  setNewDomainRoute: (v: "PROXY" | "DIRECT") => void;
  showProcesses: boolean;
  setShowProcesses: (v: boolean) => void;
  runningProcesses: string[];
  procFilter: string;
  setProcFilter: (v: string) => void;
  onSetField: <K extends keyof ProfileForm>(key: K, value: ProfileForm[K]) => void;
  onSaveProfile: () => void;
  onAddDomain: (domain: string, route: "PROXY" | "DIRECT") => void;
  onOpenProcessPicker: () => void;
  onAddProcess: (field: "process_proxy" | "process_direct", exe: string) => void;
  onRefreshConnections: () => void;
  onCloseConnection: (id: string) => void;
  onCloseAllConnections: () => void;
  onUpdateSrs: () => void;
}) {
  const { profile, busy, connections, srs } = props;
  const [connFilter, setConnFilter] = useState("");
  const [probeDomain, setProbeDomain] = useState("antigravity.google");
  const [probingSite, setProbingSite] = useState(false);
  const [siteResult, setSiteResult] = useState<SiteTroubleshootResult | null>(null);

  const runTroubleshoot = async () => {
    if (!probeDomain.trim()) return;
    setProbingSite(true);
    try {
      const res = await invoke<SiteTroubleshootResult>("diagnose_site", { domain: probeDomain.trim() });
      setSiteResult(res);
    } catch (e) {
      setSiteResult({
        domain: probeDomain.trim(),
        direct_status: null,
        direct_latency_ms: -1,
        direct_error: String(e),
        proxy_status: null,
        proxy_latency_ms: -1,
        proxy_error: null,
        routed_outbound: "unknown",
        verdict: "Ошибка проверки",
        suggestion: "Проверьте подключение и повторите",
      });
    } finally {
      setProbingSite(false);
    }
  };

  const customNodes = profile.custom_servers.filter((n) => n.enabled);
  const q = connFilter.trim().toLowerCase();
  const visibleConnections = q
    ? connections.filter((c) => `${c.host} ${c.chains.join(" ")} ${c.rule}`.toLowerCase().includes(q))
    : connections;

  return (
    <div className="stack">
      <div className="rs-grid-wide">
        {/* --------------------------- Service channels -------------------------- */}
        <Card icon="route" title="Каналы по сервисам" subtitle="Какой outbound обслуживает каждый сервис">
          <div className="flex flex-col gap-2.5">
            {CHANNEL_FIELDS.map(({ field, label, allowPrimary, youtube }) => (
              <div key={field} className="flex flex-col gap-1.5 sm:flex-row sm:items-center sm:justify-between sm:gap-3">
                <label htmlFor={`ch-${field}`} className="text-[12px] font-semibold text-[rgb(var(--rs-text))]">
                  {label}
                </label>
                <select
                  id={`ch-${field}`}
                  value={profile[field]}
                  onChange={(e) => props.onSetField(field, e.target.value)}
                  className="input sm:w-[248px]"
                >
                  {youtube ? (
                    <>
                      <option value="warp-amnezia-out">WARP / Авто (без Worker)</option>
                      <option value="direct-out">Напрямую</option>
                    </>
                  ) : (
                    <>
                      {allowPrimary && <option value="primary-auto-out">Авто (urltest)</option>}
                      <option value="warp-amnezia-out">WARP + AmneziaWG</option>
                      <option value="cf-worker-vless-out">Cloudflare Worker</option>
                      {field === "huggingface_channel" && <option value="direct-out">Напрямую</option>}
                    </>
                  )}
                  {customNodes.map((node) => (
                    <option key={node.id} value={customTag(node.id)}>
                      {regionFlag(node.region)} {node.name}
                    </option>
                  ))}
                </select>
              </div>
            ))}
          </div>

          <div className="mt-3 border-t border-[rgb(var(--rs-border)/0.7)] pt-2">
            <ToggleRow
              title="AI Guard: OpenAI"
              subtitle="Блокировать утечку AI-доменов при обрыве туннеля"
              checked={profile.ai_guard_openai}
              onChange={(v) => props.onSetField("ai_guard_openai", v)}
            />
            <ToggleRow
              title="AI Guard: Gemini"
              checked={profile.ai_guard_gemini}
              onChange={(v) => props.onSetField("ai_guard_gemini", v)}
            />
            <ToggleRow
              title="GeoIP RU напрямую"
              subtitle="Российские сети и сайты идут без туннеля"
              checked={profile.geoip_ru_direct}
              onChange={(v) => props.onSetField("geoip_ru_direct", v)}
            />
          </div>

          <div className="card-inset mt-3">
            <p className="mb-1 text-[11px] font-bold uppercase tracking-wide text-[rgb(var(--rs-muted))]">
              Пакеты сервисов в обход
            </p>
            <ToggleRow
              title="Google Auth & Media"
              subtitle="Antigravity Web, OAuth, Flow"
              checked={profile.bypass_google_auth}
              onChange={(v) => props.onSetField("bypass_google_auth", v)}
            />
            <ToggleRow
              title="AI-инструменты"
              subtitle="Perplexity, Grok, Cursor, DeepSeek"
              checked={profile.bypass_ai_extended}
              onChange={(v) => props.onSetField("bypass_ai_extended", v)}
            />
            <ToggleRow
              title="Разработка и облака"
              subtitle="GitHub, JetBrains, Docker, AWS"
              checked={profile.bypass_dev_cloud}
              onChange={(v) => props.onSetField("bypass_dev_cloud", v)}
            />
            <ToggleRow
              title="Работа и дизайн"
              subtitle="Notion, Figma, Slack, Proton"
              checked={profile.bypass_productivity}
              onChange={(v) => props.onSetField("bypass_productivity", v)}
            />
            <ToggleRow
              title="Соцсети и звонки"
              subtitle="Discord, Instagram, X, WhatsApp"
              checked={profile.bypass_social_comm}
              onChange={(v) => props.onSetField("bypass_social_comm", v)}
            />
            <ToggleRow
              title="Медиа и поездки"
              subtitle="Spotify, Netflix (без Worker)"
              checked={profile.bypass_media_travel}
              onChange={(v) => props.onSetField("bypass_media_travel", v)}
            />
          </div>

          <Button variant="primary" block className="mt-3" icon="check" onClick={props.onSaveProfile} disabled={busy}>
            Сохранить маршруты
          </Button>
        </Card>

        {/* ------------------------ Domains and processes ------------------------ */}
        <Card icon="filter" title="Домены и процессы Windows">
          <div className="grid grid-cols-[minmax(0,1fr)_104px_40px] gap-2">
            <input
              value={props.newDomain}
              onChange={(e) => props.setNewDomain(e.target.value)}
              placeholder="api.example.com"
              aria-label="Новый домен"
              className="input"
              onKeyDown={(e) => {
                if (e.key === "Enter" && props.newDomain.trim()) props.onAddDomain(props.newDomain, props.newDomainRoute);
              }}
            />
            <select
              value={props.newDomainRoute}
              onChange={(e) => props.setNewDomainRoute(e.target.value as "PROXY" | "DIRECT")}
              aria-label="Маршрут нового домена"
              className="input"
            >
              <option value="PROXY">Туннель</option>
              <option value="DIRECT">Прямо</option>
            </select>
            <Button
              variant="primary"
              icon="plus"
              aria-label="Добавить домен"
              disabled={!props.newDomain.trim() || busy}
              onClick={() => props.onAddDomain(props.newDomain, props.newDomainRoute)}
            />
          </div>

          <div className="mt-2.5 flex flex-col gap-2">
            <div className="field">
              <label className="field-label" htmlFor="rd-proxy-domains">Домены в туннель</label>
              <input
                id="rd-proxy-domains"
                value={profile.custom_proxy_domains}
                onChange={(e) => props.onSetField("custom_proxy_domains", e.target.value)}
                placeholder="через запятую: example.com, api.test"
                className="input"
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="rd-direct-domains">Домены напрямую</label>
              <input
                id="rd-direct-domains"
                value={profile.custom_direct_domains}
                onChange={(e) => props.onSetField("custom_direct_domains", e.target.value)}
                placeholder="через запятую"
                className="input"
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="rd-proxy-procs">Процессы .exe в туннель</label>
              <input
                id="rd-proxy-procs"
                value={profile.process_proxy}
                onChange={(e) => props.onSetField("process_proxy", e.target.value)}
                placeholder="Telegram.exe, Antigravity.exe"
                className="input input-mono"
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="rd-direct-procs">Процессы .exe напрямую</label>
              <input
                id="rd-direct-procs"
                value={profile.process_direct}
                onChange={(e) => props.onSetField("process_direct", e.target.value)}
                placeholder="chrome.exe, yandex.exe"
                className="input input-mono"
              />
            </div>
          </div>

          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <Button size="xs" icon="laptop" onClick={props.onOpenProcessPicker} disabled={busy}>
              Из запущенных .exe
            </Button>
            <Button size="xs" onClick={() => props.onAddProcess("process_proxy", "Antigravity.exe")}>
              + Antigravity
            </Button>
            <Button size="xs" onClick={() => props.onAddProcess("process_proxy", "Telegram.exe")}>
              + Telegram
            </Button>
            <Button
              size="xs"
              onClick={() => {
                for (const exe of ["Antigravity.exe", "Telegram.exe", "Cursor.exe", "Code.exe", "Windsurf.exe", "claude.exe"]) {
                  props.onAddProcess("process_proxy", exe);
                }
              }}
            >
              + AI / Dev VPN
            </Button>
            <Button
              size="xs"
              onClick={() => {
                for (const exe of ["yandex.exe", "browser.exe", "sberbank.exe", "vk.exe", "steam.exe", "qbittorrent.exe"]) {
                  props.onAddProcess("process_direct", exe);
                }
              }}
            >
              + РФ / Direct
            </Button>
          </div>

          {props.showProcesses && (
            <div className="card-inset mt-2.5">
              <div className="flex gap-2">
                <div className="relative flex-1">
                  <Icon name="search" size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[rgb(var(--rs-muted))]" />
                  <input
                    value={props.procFilter}
                    onChange={(e) => props.setProcFilter(e.target.value)}
                    placeholder="Фильтр процесса…"
                    aria-label="Фильтр процессов"
                    className="input !pl-8 !py-1.5 !text-[11px]"
                  />
                </div>
                <IconButton icon="close" label="Закрыть список процессов" onClick={() => props.setShowProcesses(false)} />
              </div>
              <div className="mt-2 flex max-h-44 flex-col gap-1 overflow-y-auto pr-1">
                {props.runningProcesses
                  .filter((exe) => exe.toLowerCase().includes(props.procFilter.trim().toLowerCase()))
                  .map((exe) => (
                    <div key={exe} className="flex items-center gap-2 rounded-lg px-1.5 py-1 hover:bg-[rgb(var(--rs-elevated)/0.7)]">
                      <span className="tnum min-w-0 flex-1 truncate font-mono text-[10.5px]">{exe}</span>
                      <button
                        type="button"
                        onClick={() => props.onAddProcess("process_proxy", exe)}
                        className="badge badge-accent hover:brightness-125"
                      >
                        VPN
                      </button>
                      <button
                        type="button"
                        onClick={() => props.onAddProcess("process_direct", exe)}
                        className="badge badge-neutral hover:brightness-125"
                      >
                        Direct
                      </button>
                    </div>
                  ))}
              </div>
            </div>
          )}

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[rgb(var(--rs-border)/0.7)] pt-3">
            <span className="text-[10.5px] text-[rgb(var(--rs-muted))]">
              Базы правил .srs (вкл. GeoIP RU)
              {srs && (
                <span className="tnum ml-1">
                  · <span className="t-ok">OK {srs.updated_tags.length}</span>
                  {srs.failed_tags.length > 0 && <span className="t-danger"> · ошибки {srs.failed_tags.length}</span>}
                </span>
              )}
            </span>
            <Button size="xs" icon="refresh" onClick={props.onUpdateSrs} disabled={busy}>
              Обновить .srs
            </Button>
          </div>
        </Card>
      </div>

      {/* --------------------------- Connections inspector ------------------------- */}
      <Card
        icon="network"
        title={`Инспектор соединений (${visibleConnections.length})`}
        action={
          <div className="flex gap-1.5">
            <Button size="xs" icon="refresh" onClick={props.onRefreshConnections} disabled={busy}>
              Обновить
            </Button>
            <Button size="xs" variant="danger" icon="close" onClick={props.onCloseAllConnections} disabled={busy || connections.length === 0}>
              Все
            </Button>
          </div>
        }
      >
        <div className="relative">
          <Icon name="search" size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[rgb(var(--rs-muted))]" />
          <input
            value={connFilter}
            onChange={(e) => setConnFilter(e.target.value)}
            placeholder="Фильтр по домену, цепочке или правилу…"
            aria-label="Фильтр соединений"
            className="input !pl-9"
          />
        </div>

        <div className="mt-2.5">
          {visibleConnections.length === 0 ? (
            <EmptyState
              icon="network"
              title={connections.length === 0 ? "Активных соединений нет" : "Ничего не найдено"}
              body={
                connections.length === 0
                  ? "Подключитесь и нажмите «Обновить», чтобы увидеть живые потоки через Clash API."
                  : "Измените строку фильтра — по текущему запросу соединений нет."
              }
              action={
                connections.length === 0 ? (
                  <Button size="sm" variant="primary" icon="refresh" onClick={props.onRefreshConnections} disabled={busy}>
                    Обновить
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="flex max-h-[340px] flex-col gap-1.5 overflow-y-auto pr-1">
              {visibleConnections.map((conn) => {
                const chain = conn.chains[0] ?? "direct-out";
                const isBlocked = conn.chains.some((c) => c.includes("block") || c === "reject");
                const isDirect = chain === "direct-out";
                return (
                  <div key={conn.id || `${conn.host}-${conn.dst_port}`} className="list-row !items-start !py-2">
                    <div className="min-w-0 flex-1">
                      <p className="tnum truncate font-mono text-[11px] text-[rgb(var(--rs-text))]">
                        {conn.host}
                        {conn.dst_port ? `:${conn.dst_port}` : ""}
                      </p>
                      <p className="mt-0.5 truncate text-[10px] text-[rgb(var(--rs-muted))]">
                        <span className={cx("font-semibold", isBlocked ? "t-danger" : isDirect ? "t-muted" : "t-ok")}>
                          {conn.chains.join(" → ") || "direct"}
                        </span>
                        {conn.rule ? ` · ${conn.rule}` : ""}
                        {" · "}
                        <span className="tnum">
                          ↑{formatBytes(conn.upload)} ↓{formatBytes(conn.download)}
                        </span>
                      </p>
                    </div>
                    <Button size="xs" variant="ghost" className="!px-2" onClick={() => props.onAddDomain(conn.host, "PROXY")}>
                      +VPN
                    </Button>
                    {conn.id && (
                      <IconButton size="sm" variant="danger" icon="close" label="Разорвать соединение" onClick={() => props.onCloseConnection(conn.id)} />
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </Card>

      {/* ----------------------------- Troubleshooter ------------------------------ */}
      <Card icon="wand" title="Почему сайт не открывается?">
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            value={probeDomain}
            onChange={(e) => setProbeDomain(e.target.value)}
            placeholder="antigravity.google"
            aria-label="Домен для диагностики"
            className="input flex-1"
            onKeyDown={(e) => {
              if (e.key === "Enter") void runTroubleshoot();
            }}
          />
          <Button variant="primary" icon="search" loading={probingSite} disabled={!probeDomain.trim()} onClick={() => void runTroubleshoot()} className="sm:w-40">
            Проверить
          </Button>
        </div>

        {siteResult && (
          <div className="card-inset mt-1">
            <p className="text-[12px] font-bold">
              <span className="tnum font-mono">{siteResult.domain}</span>
              {" → "}
              <span className="t-accent font-mono">{siteResult.routed_outbound}</span>
              {": "}
              {siteResult.verdict}
            </p>
            <p className="tnum mt-1 font-mono text-[10px] text-[rgb(var(--rs-muted))]">
              Direct: {siteResult.direct_status ?? "×"} ({siteResult.direct_latency_ms} мс) · VPN:{" "}
              {siteResult.proxy_status ?? "×"} ({siteResult.proxy_latency_ms} мс)
            </p>
            <div className="mt-2 flex items-center justify-between gap-2">
              <span className="text-[10.5px] leading-snug text-[rgb(var(--rs-muted))]">{siteResult.suggestion}</span>
              <Button size="xs" className="flex-none" onClick={() => props.onAddDomain(siteResult.domain, "PROXY")}>
                + В туннель
              </Button>
            </div>
          </div>
        )}

        <div className="flex flex-wrap gap-1.5">
          {QUICK_FLOW_AG_DOMAINS.map((d) => (
            <button key={d} type="button" onClick={() => props.onAddDomain(d, "PROXY")} className="chip !text-[10px]">
              + {d}
            </button>
          ))}
        </div>
      </Card>
    </div>
  );
}
