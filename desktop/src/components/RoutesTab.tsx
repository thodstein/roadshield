import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { LiveConnection, ProfileForm, SiteTroubleshootResult, SrsResult } from "../types";
import { customTag, formatBytes, regionFlag } from "../utils";

const QUICK_FLOW_AG_DOMAINS = [
  "lh3.googleusercontent.com",
  "storage.googleapis.com",
  "accounts.google.com",
  "oauth2.googleapis.com",
  "cloudcode-pa.googleapis.com",
  "daily-cloudcode-pa.googleapis.com",
];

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
    <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5 text-[11px]">
      <div className="rs-grid-wide">
        <section className="rs-card space-y-1.5">
          <h2 className="text-xs font-semibold text-rs-text">Каналы и привязка узлов по сервисам</h2>
          {(
            [
              ["telegram_channel", "Telegram", true],
              ["claude_channel", "Claude (fail-closed)", false],
              ["ai_general_channel", "ChatGPT / Gemini", true],
              ["huggingface_channel", "Hugging Face", true],
              ["youtube_channel", "YouTube (без Worker)", false],
            ] as const
          ).map(([field, label, allowPrimary]) => {
            const isYoutube = field === "youtube_channel";
            return (
              <label key={field} className="flex items-center justify-between gap-2">
                <span className="text-rs-text">{label}</span>
                <select
                  value={profile[field]}
                  onChange={(e) => props.onSetField(field, e.target.value)}
                  className="rs-input w-48 text-[10px]"
                >
                  {isYoutube ? (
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
              </label>
            );
          })}

          <div className="flex flex-wrap gap-3 pt-1 text-[10px]">
            <label className="flex items-center gap-1.5">
              <input type="checkbox" checked={profile.ai_guard_openai} onChange={(e) => props.onSetField("ai_guard_openai", e.target.checked)} className="accent-sky-400" />
              AI Guard OpenAI
            </label>
            <label className="flex items-center gap-1.5">
              <input type="checkbox" checked={profile.ai_guard_gemini} onChange={(e) => props.onSetField("ai_guard_gemini", e.target.checked)} className="accent-sky-400" />
              Gemini
            </label>
            <label className="flex items-center gap-1.5">
              <input type="checkbox" checked={profile.geoip_ru_direct} onChange={(e) => props.onSetField("geoip_ru_direct", e.target.checked)} className="accent-sky-400" />
              GeoIP RU напрямую
            </label>
          </div>

          <div className="space-y-1 rounded-xl border border-rs-border bg-rs-elevated/40 p-2">
            <p className="text-[10px] font-semibold text-rs-text">Пакеты сервисов в обход</p>
            <label className="flex items-center justify-between text-[10px] font-semibold text-rs-text">
              <span>Google Auth & Media (Antigravity Web, OAuth, Flow)</span>
              <input type="checkbox" checked={profile.bypass_google_auth} onChange={(e) => props.onSetField("bypass_google_auth", e.target.checked)} className="accent-sky-400" />
            </label>
            <label className="flex items-center justify-between text-[10px] text-rs-muted">
              <span>AI-инструменты (Perplexity, Grok, Cursor, DeepSeek)</span>
              <input type="checkbox" checked={profile.bypass_ai_extended} onChange={(e) => props.onSetField("bypass_ai_extended", e.target.checked)} className="accent-sky-400" />
            </label>
            <label className="flex items-center justify-between text-[10px] text-rs-muted">
              <span>Разработка и облака (GitHub, JetBrains, Docker, AWS)</span>
              <input type="checkbox" checked={profile.bypass_dev_cloud} onChange={(e) => props.onSetField("bypass_dev_cloud", e.target.checked)} className="accent-sky-400" />
            </label>
            <label className="flex items-center justify-between text-[10px] text-rs-muted">
              <span>Работа и дизайн (Notion, Figma, Slack, Proton)</span>
              <input type="checkbox" checked={profile.bypass_productivity} onChange={(e) => props.onSetField("bypass_productivity", e.target.checked)} className="accent-sky-400" />
            </label>
            <label className="flex items-center justify-between text-[10px] text-rs-muted">
              <span>Соцсети и звонки (Discord, Instagram, X, WhatsApp)</span>
              <input type="checkbox" checked={profile.bypass_social_comm} onChange={(e) => props.onSetField("bypass_social_comm", e.target.checked)} className="accent-sky-400" />
            </label>
            <label className="flex items-center justify-between text-[10px] text-rs-muted">
              <span>Медиа и поездки (Spotify, Netflix, без Worker)</span>
              <input type="checkbox" checked={profile.bypass_media_travel} onChange={(e) => props.onSetField("bypass_media_travel", e.target.checked)} className="accent-sky-400" />
            </label>
          </div>
          <button type="button" onClick={props.onSaveProfile} disabled={busy} className="rs-btn-primary w-full">
            Сохранить маршруты
          </button>
        </section>

        <section className="rs-card space-y-1.5">
          <h2 className="text-xs font-semibold text-rs-text">Домены и процессы Windows</h2>
          <div className="flex gap-1">
            <input value={props.newDomain} onChange={(e) => props.setNewDomain(e.target.value)} placeholder="api.example.com" className="rs-input flex-1" />
            <select value={props.newDomainRoute} onChange={(e) => props.setNewDomainRoute(e.target.value as "PROXY" | "DIRECT")} className="rs-input w-24">
              <option value="PROXY">Туннель</option>
              <option value="DIRECT">Прямо</option>
            </select>
            <button type="button" onClick={() => props.onAddDomain(props.newDomain, props.newDomainRoute)} disabled={!props.newDomain.trim() || busy} className="rs-btn-primary">
              +
            </button>
          </div>
          <input value={profile.custom_proxy_domains} onChange={(e) => props.onSetField("custom_proxy_domains", e.target.value)} placeholder="Домены в туннель (через запятую)" className="rs-input" />
          <input value={profile.custom_direct_domains} onChange={(e) => props.onSetField("custom_direct_domains", e.target.value)} placeholder="Домены напрямую (через запятую)" className="rs-input" />
          <input value={profile.process_proxy} onChange={(e) => props.onSetField("process_proxy", e.target.value)} placeholder="Процессы .exe в туннель" className="rs-input" />
          <input value={profile.process_direct} onChange={(e) => props.onSetField("process_direct", e.target.value)} placeholder="Процессы .exe напрямую" className="rs-input" />
          <div className="flex flex-wrap gap-1 pt-0.5">
            <button type="button" onClick={props.onOpenProcessPicker} disabled={busy} className="rs-btn text-[10px]">
              Из запущенных .exe
            </button>
            <button type="button" onClick={() => props.onAddProcess("process_proxy", "Antigravity.exe")} className="rs-btn text-[10px]">+ Antigravity</button>
            <button type="button" onClick={() => props.onAddProcess("process_proxy", "Telegram.exe")} className="rs-btn text-[10px]">+ Telegram</button>
            <button
              type="button"
              onClick={() => {
                for (const exe of ["Antigravity.exe", "Telegram.exe", "Cursor.exe", "Code.exe", "Windsurf.exe", "claude.exe"]) {
                  props.onAddProcess("process_proxy", exe);
                }
              }}
              className="rs-btn text-[10px]"
            >
              + AI / Dev VPN
            </button>
            <button
              type="button"
              onClick={() => {
                for (const exe of ["yandex.exe", "browser.exe", "sberbank.exe", "vk.exe", "steam.exe", "qbittorrent.exe"]) {
                  props.onAddProcess("process_direct", exe);
                }
              }}
              className="rs-btn text-[10px]"
            >
              + РФ / Direct
            </button>
          </div>
          {props.showProcesses && (
            <div className="space-y-1 rounded-xl border border-rs-border bg-rs-elevated/40 p-2">
              <div className="flex gap-1">
                <input value={props.procFilter} onChange={(e) => props.setProcFilter(e.target.value)} placeholder="Фильтр процесса..." className="rs-input flex-1 text-[10px]" />
                <button type="button" onClick={() => props.setShowProcesses(false)} className="rs-btn text-[10px]">✕</button>
              </div>
              <div className="max-h-36 space-y-1 overflow-y-auto">
                {props.runningProcesses
                  .filter((exe) => exe.toLowerCase().includes(props.procFilter.trim().toLowerCase()))
                  .map((exe) => (
                    <div key={exe} className="flex items-center gap-1 text-[10px]">
                      <span className="min-w-0 flex-1 truncate font-mono text-rs-text">{exe}</span>
                      <button type="button" onClick={() => props.onAddProcess("process_proxy", exe)} className="rounded bg-rs-accent/20 px-1.5 py-0.5 text-[9px] text-rs-accent">VPN</button>
                      <button type="button" onClick={() => props.onAddProcess("process_direct", exe)} className="rounded bg-rs-surface px-1.5 py-0.5 text-[9px] text-rs-muted">Direct</button>
                    </div>
                  ))}
              </div>
            </div>
          )}
          <div className="flex items-center justify-between border-t border-rs-border/60 pt-2">
            <span className="text-[10px] text-rs-muted">
              Базы правил (.srs, вкл. GeoIP RU)
              {srs && ` • OK: ${srs.updated_tags.length}, Ошибки: ${srs.failed_tags.length}`}
            </span>
            <button type="button" onClick={props.onUpdateSrs} disabled={busy} className="rs-btn py-0.5 text-[10px]">
              Обновить .srs
            </button>
          </div>
        </section>
      </div>

      <section className="rs-card space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-1.5">
          <h2 className="text-xs font-semibold text-rs-text">
            Инспектор соединений ({visibleConnections.length})
          </h2>
          <div className="flex gap-1">
            <button type="button" onClick={props.onRefreshConnections} disabled={busy} className="rs-btn py-0.5 text-[10px]">
              Обновить
            </button>
            <button
              type="button"
              onClick={props.onCloseAllConnections}
              disabled={busy || connections.length === 0}
              className="rs-btn py-0.5 text-[10px] text-rs-red"
            >
              Закрыть все
            </button>
          </div>
        </div>
        <input
          value={connFilter}
          onChange={(e) => setConnFilter(e.target.value)}
          placeholder="Фильтр по домену, цепочке или правилу…"
          className="rs-input text-[10px]"
        />
        {visibleConnections.length === 0 ? (
          <p className="text-[10px] text-rs-muted">Подключитесь и нажмите «Обновить» для просмотра активных потоков.</p>
        ) : (
          <div className="max-h-56 space-y-1 overflow-y-auto">
            {visibleConnections.map((conn) => {
              const chain = conn.chains[0] ?? "direct-out";
              const isBlocked = conn.chains.some((c) => c.includes("block") || c === "reject");
              const isDirect = chain === "direct-out";
              return (
                <div
                  key={conn.id || `${conn.host}-${conn.dst_port}`}
                  className="flex items-center gap-1.5 rounded-lg border border-rs-border/60 bg-rs-elevated/50 px-2 py-1 text-[10px]"
                >
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-mono text-rs-text">
                      {conn.host}
                      {conn.dst_port ? `:${conn.dst_port}` : ""}
                    </p>
                    <p className="truncate text-[9px] text-rs-muted">
                      <span className={isBlocked ? "text-rs-red" : isDirect ? "text-rs-muted" : "text-rs-green"}>
                        {conn.chains.join(" → ") || "direct"}
                      </span>
                      {conn.rule ? ` • ${conn.rule}` : ""}
                      {" • "}↑{formatBytes(conn.upload)} ↓{formatBytes(conn.download)}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => props.onAddDomain(conn.host, "PROXY")}
                    className="rounded bg-rs-accent/20 px-1.5 py-0.5 text-[9px] text-rs-accent"
                  >
                    +VPN
                  </button>
                  {conn.id && (
                    <button
                      type="button"
                      onClick={() => props.onCloseConnection(conn.id)}
                      className="rounded bg-rs-red/15 px-1.5 py-0.5 text-[9px] text-rs-red"
                      title="Разорвать соединение"
                    >
                      ✕
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
      <section className="rs-card space-y-2">
        <h2 className="text-xs font-semibold text-rs-text">Почему сайт не открывается? (Troubleshooter)</h2>
        <div className="flex gap-1">
          <input
            value={probeDomain}
            onChange={(e) => setProbeDomain(e.target.value)}
            placeholder="antigravity.google"
            className="rs-input flex-1 text-[10px]"
          />
          <button type="button" onClick={runTroubleshoot} disabled={probingSite || !probeDomain.trim()} className="rs-btn-primary text-[10px]">
            {probingSite ? "…" : "Проверить"}
          </button>
        </div>
        {siteResult && (
          <div className="space-y-1 rounded-lg border border-rs-border/70 bg-rs-elevated/50 p-2 text-[10px]">
            <p className="font-semibold text-rs-text">
              {siteResult.domain} → <span className="font-mono text-rs-accent">{siteResult.routed_outbound}</span>: {siteResult.verdict}
            </p>
            <p className="font-mono text-[9px] text-rs-muted">
              Direct: {siteResult.direct_status ?? "×"} ({siteResult.direct_latency_ms} мс) • VPN: {siteResult.proxy_status ?? "×"} ({siteResult.proxy_latency_ms} мс)
            </p>
            <div className="flex items-center justify-between gap-2">
              <span className="text-[9px] text-rs-muted">{siteResult.suggestion}</span>
              <button
                type="button"
                onClick={() => props.onAddDomain(siteResult.domain, "PROXY")}
                className="shrink-0 rounded bg-rs-accent/20 px-1.5 py-0.5 text-[9px] text-rs-accent"
              >
                + В туннель
              </button>
            </div>
          </div>
        )}
        <div className="flex flex-wrap gap-1">
          {QUICK_FLOW_AG_DOMAINS.map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => props.onAddDomain(d, "PROXY")}
              className="rounded-md border border-rs-border/70 bg-rs-elevated/50 px-1.5 py-0.5 text-[9px] text-rs-muted hover:border-rs-accent/50 hover:text-rs-accent"
            >
              + {d}
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}
