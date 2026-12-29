import { useMemo, useState } from "react";
import { renderQrSvg } from "../qr";
import type { ClashProxyState, CleanCatalog, CustomServerNode, ProfileForm, RelayPreset, ScanResult, ServerPing } from "../types";
import { buildShareUri, customTag, protocolBadge, regionFlag, tierForScore, tierStyle } from "../utils";

export function ServersTab(props: {
  profile: ProfileForm;
  catalog: CleanCatalog;
  busy: boolean;
  pings: Record<string, ServerPing>;
  edgePings: ServerPing[];
  scan: ScanResult | null;
  clashProxies: ClashProxyState;
  selectedFeeds: string[];
  setSelectedFeeds: React.Dispatch<React.SetStateAction<string[]>>;
  customSubUrl: string;
  setCustomSubUrl: (v: string) => void;
  dpiOnly: boolean;
  setDpiOnly: (v: boolean) => void;
  uriInput: string;
  setUriInput: (v: string) => void;
  onDiscover: () => void;
  onDeepVet: () => void;
  onCleanDead: () => void;
  onPingAll: () => void;
  onEdgeScan: () => void;
  onWarpScan: () => void;
  onToggleRelay: (relay: RelayPreset) => void;
  onSelectPreferred: (tag: string) => void;
  onTogglePin: (id: string) => void;
  onRemoveServer: (id: string) => void;
  onImportUris: (overrideText?: string) => void;
  onSaveSubUrl: (url: string) => void;
  onRemoveSubUrl: (url: string) => void;
  onRefreshCustomSub: (url: string) => void;
  onOpenRelayWizard: () => void;
  onNotify: (text: string) => void;
}) {
  const { profile, catalog, busy, pings, edgePings, scan, clashProxies } = props;
  const [search, setSearch] = useState("");
  const [protoFilter, setProtoFilter] = useState<"all" | "reality" | "hy2" | "ws" | "trojan" | "other">("all");
  const [sortBy, setSortBy] = useState<"pinned" | "score" | "ping">("pinned");
  const [showWorkerDrawer, setShowWorkerDrawer] = useState(false);
  const [qrNode, setQrNode] = useState<CustomServerNode | null>(null);

  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = profile.custom_servers.filter((node) => {
      if (q) {
        const hay = `${node.name} ${node.server} ${node.region ?? ""} ${node.protocol}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (protoFilter === "reality") return node.protocol === "vless_reality";
      if (protoFilter === "hy2") return node.protocol === "hysteria2" || node.protocol === "tuic";
      if (protoFilter === "ws") return node.protocol === "vless_ws";
      if (protoFilter === "trojan") return node.protocol === "trojan";
      if (protoFilter === "other") return !["vless_reality", "hysteria2", "tuic", "vless_ws", "trojan"].includes(node.protocol);
      return true;
    });
    return [...list].sort((a: CustomServerNode, b: CustomServerNode) => {
      const la = pings[customTag(a.id)]?.reachable ? pings[customTag(a.id)].latency_ms : (a.last_latency_ms && a.last_latency_ms > 0 ? a.last_latency_ms : 99999);
      const lb = pings[customTag(b.id)]?.reachable ? pings[customTag(b.id)].latency_ms : (b.last_latency_ms && b.last_latency_ms > 0 ? b.last_latency_ms : 99999);
      if (sortBy === "ping") return la - lb;
      if (sortBy === "score") return (b.quality_score ?? 0) - (a.quality_score ?? 0);
      return Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)) || (b.quality_score ?? 0) - (a.quality_score ?? 0);
    });
  }, [profile.custom_servers, search, protoFilter, sortBy, pings]);

  return (
    <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5">
      <section className="rs-card space-y-2 border-rs-accent/40">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-bold text-rs-text">Умный подбор качественных серверов</h2>
          <label className="flex items-center gap-1 text-[10px] text-rs-text">
            <input type="checkbox" checked={props.dpiOnly} onChange={(e) => props.setDpiOnly(e.target.checked)} className="accent-sky-400" />
            DPI-стойкие
          </label>
        </div>
        <div className="flex flex-wrap gap-1">
          {catalog.subscriptions.map((sub) => {
            const active = props.selectedFeeds.includes(sub.id);
            return (
              <button
                key={sub.id}
                type="button"
                onClick={() =>
                  props.setSelectedFeeds((prev) =>
                    prev.includes(sub.id) ? prev.filter((id) => id !== sub.id) : [...prev, sub.id],
                  )
                }
                className={`rounded-md border px-2 py-0.5 text-[9px] font-medium transition ${
                  active ? "border-rs-accent/60 bg-rs-accent/20 text-rs-text" : "border-rs-border bg-rs-elevated text-rs-muted"
                }`}
              >
                {sub.name}
              </button>
            );
          })}
        </div>
        <div className="flex gap-1">
          <input
            value={props.customSubUrl}
            onChange={(e) => props.setCustomSubUrl(e.target.value)}
            placeholder="Своя HTTPS-подписка (опционально)"
            className="rs-input flex-1 text-[10px]"
          />
          <button
            type="button"
            disabled={busy || !props.customSubUrl.trim().startsWith("https://")}
            onClick={() => props.onSaveSubUrl(props.customSubUrl.trim())}
            className="rs-btn shrink-0 text-[9px]"
          >
            + Сохранить
          </button>
        </div>
        {profile.subscription_urls.length > 0 && (
          <div className="space-y-1">
            {profile.subscription_urls.map((url) => (
              <div key={url} className="flex items-center gap-1 rounded-lg border border-rs-border/60 bg-rs-elevated/50 px-2 py-0.5 text-[9px]">
                <span className="min-w-0 flex-1 truncate font-mono text-rs-muted">{url}</span>
                <button type="button" disabled={busy} onClick={() => props.onRefreshCustomSub(url)} className="text-rs-accent">↻</button>
                <button type="button" disabled={busy} onClick={() => props.onRemoveSubUrl(url)} className="text-rs-red">✕</button>
              </div>
            ))}
          </div>
        )}
        <div className="flex gap-1.5">
          <button type="button" onClick={props.onDiscover} disabled={busy} className="rs-btn-primary flex-1">
            Найти и проверить
          </button>
          <button type="button" onClick={props.onDeepVet} disabled={busy} className="rs-btn">
            Тест HF/AI
          </button>
          <button type="button" onClick={props.onCleanDead} disabled={busy} className="rs-btn text-rs-red">
            Очистить мёртвые
          </button>
          <button type="button" onClick={props.onPingAll} disabled={busy} className="rs-btn">
            Пинг
          </button>
        </div>
      </section>

      <section className="rs-card space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold text-rs-text">
            Пул серверов ({filteredServers.length}/{profile.custom_servers.length})
          </h2>
          <div className="flex gap-1">
            {([
              ["pinned", "★"],
              ["score", "Рейтинг"],
              ["ping", "Пинг"],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setSortBy(key)}
                className={`rounded px-1.5 py-0.5 text-[9px] font-medium transition ${
                  sortBy === key ? "bg-rs-accent text-slate-950" : "bg-rs-elevated text-rs-muted"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Поиск по имени, IP или стране (DE, NL, FI)…"
          className="rs-input text-[10px]"
        />
        <div className="flex flex-wrap gap-1">
          {([
            ["all", "Все"],
            ["reality", "REALITY"],
            ["hy2", "HY2/TUIC"],
            ["ws", "WS+TLS"],
            ["trojan", "TROJAN"],
            ["other", "Другие"],
          ] as const).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setProtoFilter(key)}
              className={`rounded-md border px-2 py-0.5 text-[9px] font-medium transition ${
                protoFilter === key
                  ? "border-rs-accent bg-rs-accent/20 text-rs-accent"
                  : "border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {filteredServers.length === 0 ? (
          <div className="rounded-xl border border-dashed border-rs-border p-3 text-center text-[10px] text-rs-muted">
            {profile.custom_servers.length === 0
              ? "Нет серверов. Нажмите «Найти и проверить» выше или импортируйте URI ниже."
              : "Ничего не найдено по текущему фильтру."}
          </div>
        ) : (
          <div className="rs-grid-wide">
            {filteredServers.map((node) => {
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
                    <span className="text-[11px]">{regionFlag(node.region)}</span>
                    <p className="min-w-0 flex-1 truncate text-[11px] font-semibold text-rs-text">{node.name}</p>
                    {lat >= 0 && (
                      <span className={`font-mono text-[10px] ${lat < 180 ? "text-rs-green" : lat < 400 ? "text-rs-yellow" : "text-rs-red"}`}>
                        {lat}мс
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-1">
                    <p className="min-w-0 flex-1 truncate font-mono text-[9px] text-rs-muted">{node.server}:{node.port}</p>
                    {node.verified_hf && <span className="rounded bg-rs-green/15 px-1 text-[8px] font-bold text-rs-green">HF</span>}
                    {node.verified_claude && <span className="rounded bg-rs-green/15 px-1 text-[8px] font-bold text-rs-green">AI</span>}
                    {node.verified_telegram && <span className="rounded bg-rs-green/15 px-1 text-[8px] font-bold text-rs-green">TG</span>}
                    {node.verified_youtube && <span className="rounded bg-rs-green/15 px-1 text-[8px] font-bold text-rs-green">YT</span>}
                    <button
                      type="button"
                      onClick={() => props.onTogglePin(node.id)}
                      disabled={busy}
                      className={`rounded px-1 py-0.5 text-[10px] transition ${
                        node.pinned ? "bg-rs-yellow/25 text-rs-yellow" : "bg-rs-surface/70 text-rs-muted hover:text-rs-yellow"
                      }`}
                      title={node.pinned ? "Открепить" : "Закрепить"}
                    >
                      {node.pinned ? "★" : "☆"}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard?.writeText(buildShareUri(node));
                        props.onNotify(`URI скопирован: ${node.name}`);
                      }}
                      className="rounded bg-rs-surface/70 px-1 py-0.5 text-[8px] text-rs-text hover:opacity-80"
                    >
                      URI
                    </button>
                    <button
                      type="button"
                      onClick={() => setQrNode(node)}
                      className="rounded bg-rs-surface/70 px-1 py-0.5 text-[8px] text-rs-text hover:opacity-80"
                      title="QR-код для переноса на телефон"
                    >
                      QR
                    </button>
                    <button
                      type="button"
                      onClick={() => props.onSelectPreferred(tag)}
                      disabled={busy}
                      className={`rounded px-2 py-0.5 text-[9px] font-semibold transition ${
                        selected || clashProxies.primary_now === tag
                          ? "bg-rs-green text-slate-950"
                          : "bg-rs-accent/20 text-rs-accent hover:bg-rs-accent/35"
                      }`}
                    >
                      {selected || clashProxies.primary_now === tag ? "Активен" : "Выбрать"}
                    </button>
                    <button type="button" onClick={() => props.onRemoveServer(node.id)} className="text-[11px] text-rs-red" title="Удалить">
                      ✕
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <div className="rs-grid-wide">
        <section className="rs-card space-y-2">
          <h2 className="text-xs font-semibold text-rs-text">Добавить личный узел / импорт URI</h2>
          <textarea
            value={props.uriInput}
            onChange={(e) => props.setUriInput(e.target.value)}
            rows={2}
            placeholder="vless://, hy2://, tuic://, trojan://, ss://, wg://, socks5://, ssh://"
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
                      props.onNotify("Буфер обмена пуст");
                      return;
                    }
                    props.setUriInput(clean);
                    props.onImportUris(clean);
                  })
                  .catch(() => props.onNotify("Нет доступа к буферу обмена"));
              }}
              disabled={busy}
              className="rs-btn flex-1"
            >
              Из буфера
            </button>
            <button type="button" onClick={() => props.onImportUris()} disabled={busy || !props.uriInput.trim()} className="rs-btn-primary flex-1">
              Импортировать
            </button>
          </div>
          <button type="button" onClick={props.onOpenRelayWizard} className="rs-btn w-full text-[10px]">
            Мастер личного релея (Deno / VPS / SSH)
          </button>
        </section>

        <section className="rs-card space-y-1.5">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold text-rs-text">WARP и Cloudflare Worker релеи</h2>
            <button type="button" onClick={() => setShowWorkerDrawer((v) => !v)} className="text-[10px] text-rs-accent">
              {showWorkerDrawer ? "Скрыть" : "Показать"}
            </button>
          </div>
          {showWorkerDrawer && (
            <div className="space-y-2 pt-1">
              <div className="flex gap-1.5">
                <button type="button" onClick={props.onEdgeScan} disabled={busy} className="rs-btn flex-1">Edge IP</button>
                <button type="button" onClick={props.onWarpScan} disabled={busy} className="rs-btn flex-1">WARP UDP</button>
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
                <div className="text-[10px] text-rs-muted">
                  WARP scan: {scan.probed} проверено, {scan.endpoints.length} найдено ({scan.duration_ms} мс)
                </div>
              )}
              <div className="space-y-1">
                {catalog.relays.map((relay) => {
                  const enabled = profile.extra_worker_relays.includes(relay.id);
                  return (
                    <div key={relay.id} className="flex items-center gap-2 rounded-xl border border-rs-border/60 bg-rs-elevated/60 px-2 py-1">
                      <span className="rounded bg-rs-accent/15 px-1.5 py-0.5 text-[9px] font-bold text-rs-accent">{relay.region}</span>
                      <p className="min-w-0 flex-1 truncate text-[10px] font-medium text-rs-text">{relay.name}</p>
                      <input type="checkbox" checked={enabled} onChange={() => props.onToggleRelay(relay)} className="accent-sky-400" />
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </section>
      </div>

      {qrNode && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm">
          <div className="rs-card w-full max-w-xs space-y-2.5 border-rs-accent/50 p-4 text-center">
            <div className="flex items-center justify-between">
              <h3 className="truncate text-xs font-bold text-rs-text">{qrNode.name}</h3>
              <button type="button" onClick={() => setQrNode(null)} className="text-xs text-rs-muted hover:text-rs-text">✕</button>
            </div>
            <div className="flex justify-center rounded-xl bg-white p-2.5">
              <img
                src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(renderQrSvg(buildShareUri(qrNode), 4, 2))}`}
                alt={qrNode.name}
                className="h-44 w-44"
              />
            </div>
            <p className="font-mono text-[9px] text-rs-muted">{qrNode.server}:{qrNode.port}</p>
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(buildShareUri(qrNode));
                  props.onNotify(`URI скопирован: ${qrNode.name}`);
                }}
                className="rs-btn-primary flex-1 text-[10px]"
              >
                Копировать URI
              </button>
              <button type="button" onClick={() => setQrNode(null)} className="rs-btn flex-1 text-[10px]">
                Закрыть
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
