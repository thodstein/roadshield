import { useMemo, useState } from "react";
import { renderQrSvg } from "../qr";
import type {
  ClashProxyState,
  CleanCatalog,
  CustomServerNode,
  ProfileForm,
  RelayPreset,
  ScanResult,
  ServerPing,
} from "../types";
import { buildShareUri, customTag, protocolBadge, regionFlag, tierForScore } from "../utils";
import { panelKindOf, resolvePanelUrl } from "../panelSubscription";
import { Icon } from "./icons";
import { Badge, Button, Card, EmptyState, IconButton, Modal, Segmented, Switch, cx } from "./ui";

type ProtoFilter = "all" | "reality" | "hy2" | "ws" | "trojan" | "other";
type SortBy = "pinned" | "score" | "ping";

const PROTO_FILTERS: { key: ProtoFilter; label: string }[] = [
  { key: "all", label: "Все" },
  { key: "reality", label: "REALITY" },
  { key: "hy2", label: "HY2/TUIC" },
  { key: "ws", label: "WS+TLS" },
  { key: "trojan", label: "TROJAN" },
  { key: "other", label: "Другие" },
];

function tierTone(tier: string): "ok" | "accent" | "warn" | "neutral" {
  if (tier === "S") return "ok";
  if (tier === "A") return "accent";
  if (tier === "B") return "warn";
  return "neutral";
}

function protocolLabel(node: CustomServerNode): string {
  return node.grpc_service_name ? "REALITY gRPC" : node.http_upgrade ? "HTTPUPGRADE" : protocolBadge(node.protocol);
}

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
  onLoadPanelUrl: (url: string) => void;
  onRemoveSubUrl: (url: string) => void;
  onRefreshCustomSub: (url: string) => void;
  onOpenRelayWizard: () => void;
  onNotify: (text: string) => void;
}) {
  const { profile, catalog, busy, pings, edgePings, scan, clashProxies } = props;
  const [search, setSearch] = useState("");
  const [protoFilter, setProtoFilter] = useState<ProtoFilter>("all");
  const [sortBy, setSortBy] = useState<SortBy>("pinned");
  const [showWorkerDrawer, setShowWorkerDrawer] = useState(false);
  const [qrNode, setQrNode] = useState<CustomServerNode | null>(null);
  const [panelBase, setPanelBase] = useState("");
  const [panelToken, setPanelToken] = useState("");
  const panelUrl = useMemo(() => resolvePanelUrl(panelBase, panelToken), [panelBase, panelToken]);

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
      if (protoFilter === "other")
        return !["vless_reality", "hysteria2", "tuic", "vless_ws", "trojan"].includes(node.protocol);
      return true;
    });
    return [...list].sort((a: CustomServerNode, b: CustomServerNode) => {
      const la = pings[customTag(a.id)]?.reachable
        ? pings[customTag(a.id)].latency_ms
        : a.last_latency_ms && a.last_latency_ms > 0
          ? a.last_latency_ms
          : 99999;
      const lb = pings[customTag(b.id)]?.reachable
        ? pings[customTag(b.id)].latency_ms
        : b.last_latency_ms && b.last_latency_ms > 0
          ? b.last_latency_ms
          : 99999;
      if (sortBy === "ping") return la - lb;
      if (sortBy === "score") return (b.quality_score ?? 0) - (a.quality_score ?? 0);
      return Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)) || (b.quality_score ?? 0) - (a.quality_score ?? 0);
    });
  }, [profile.custom_servers, search, protoFilter, sortBy, pings]);

  return (
    <div className="stack">
      {/* ------------------------------ Discovery ------------------------------ */}
      <Card
        icon="sparkles"
        title="Умный подбор серверов"
        subtitle="Публичные анти-DPI фиды с глубокой проверкой через sing-box"
        action={
          <div className="flex items-center gap-2 text-[11.5px] font-semibold text-[rgb(var(--rs-text))]">
            <Switch checked={props.dpiOnly} onChange={props.setDpiOnly} label="Только DPI-стойкие" />
            <span className="hidden sm:inline">DPI-стойкие</span>
          </div>
        }
      >
        <div className="flex flex-wrap gap-1.5">
          {catalog.subscriptions.map((sub) => {
            const active = props.selectedFeeds.includes(sub.id);
            return (
              <button
                key={sub.id}
                type="button"
                aria-pressed={active}
                title={sub.description}
                onClick={() =>
                  props.setSelectedFeeds((prev) =>
                    prev.includes(sub.id) ? prev.filter((id) => id !== sub.id) : [...prev, sub.id],
                  )
                }
                className={cx("chip", active && "is-active")}
              >
                {sub.name}
              </button>
            );
          })}
        </div>

        <div className="mt-2.5 flex flex-col gap-2 sm:flex-row">
          <div className="relative flex-1">
            <Icon name="link" size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[rgb(var(--rs-muted))]" />
            <input
              value={props.customSubUrl}
              onChange={(e) => props.setCustomSubUrl(e.target.value)}
              placeholder="Своя HTTPS-подписка (опционально)"
              aria-label="URL своей подписки"
              className="input !pl-8"
            />
          </div>
          <Button
            size="md"
            icon="plus"
            disabled={busy || !props.customSubUrl.trim().startsWith("https://")}
            onClick={() => props.onSaveSubUrl(props.customSubUrl.trim())}
          >
            Сохранить
          </Button>
        </div>

        {profile.subscription_urls.length > 0 && (
          <div className="mt-2 flex flex-col gap-1.5">
            {profile.subscription_urls.map((url) => (
              <div key={url} className="list-row !py-1.5">
                <Icon name="link" size={13} className="flex-none text-[rgb(var(--rs-muted))]" />
                <span className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-[rgb(var(--rs-muted))]">{url}</span>
                <IconButton size="sm" icon="refresh" label="Обновить подписку" disabled={busy} onClick={() => props.onRefreshCustomSub(url)} />
                <IconButton size="sm" variant="danger" icon="close" label="Удалить подписку" disabled={busy} onClick={() => props.onRemoveSubUrl(url)} />
              </div>
            ))}
          </div>
        )}

        <div className="mt-3 border-t border-[rgb(var(--rs-border))] pt-3">
          <div className="text-[12px] font-semibold text-[rgb(var(--rs-text))]">Мастер панели 3x-ui / Marzban / S-UI</div>
          <p className="t-sm t-muted">
            Укажите адрес панели и токен подписки — RoadShield соберёт ссылку /sub/&lt;token&gt;, сохранит её в подписках и сразу запустит поиск серверов. Можно вставить и готовую ссылку подписки без токена.
          </p>
          <div className="mt-2 grid gap-2 sm:grid-cols-2">
            <input
              value={panelBase}
              onChange={(e) => setPanelBase(e.target.value)}
              placeholder="https://panel.example.com:2053"
              aria-label="Адрес панели или ссылка подписки"
              className="input"
            />
            <input
              value={panelToken}
              onChange={(e) => setPanelToken(e.target.value)}
              placeholder="Токен подписки (если известен)"
              aria-label="Токен подписки"
              className="input"
            />
          </div>
          {panelUrl ? (
            <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
              <span className="min-w-0 flex-1 truncate font-mono text-[10.5px] text-[rgb(var(--rs-muted))]">
                {panelKindOf(panelUrl)} · {panelUrl}
              </span>
              <Button
                size="md"
                icon="plus"
                disabled={busy}
                onClick={() => {
                  props.onLoadPanelUrl(panelUrl);
                  setPanelBase("");
                  setPanelToken("");
                }}
              >
                Сохранить и загрузить
              </Button>
            </div>
          ) : panelBase.trim() ? (
            <p className="t-sm mt-2 text-rose-400">
              Нужен корректный https:// адрес панели и токен (3–128 символов) либо полная https-ссылка /sub/&lt;token&gt;.
            </p>
          ) : null}
        </div>

        <div className="mt-3 grid grid-cols-2 gap-2 sm:flex sm:flex-wrap">
          <Button variant="primary" icon="search" loading={busy} onClick={props.onDiscover} className="col-span-2 sm:col-span-1 sm:flex-1">
            Найти и проверить
          </Button>
          <Button icon="activity" disabled={busy} onClick={props.onDeepVet} className="flex-1">
            Тест HF/AI
          </Button>
          <Button icon="trash" variant="danger" disabled={busy} onClick={props.onCleanDead} className="flex-1">
            Очистить мёртвые
          </Button>
          <Button icon="gauge" disabled={busy} onClick={props.onPingAll} className="flex-1">
            Пинг всех
          </Button>
        </div>
      </Card>

      {/* -------------------------------- Pool --------------------------------- */}
      <Card
        icon="server"
        title={`Пул серверов (${filteredServers.length}/${profile.custom_servers.length})`}
        action={
          <Segmented<SortBy>
            ariaLabel="Сортировка"
            value={sortBy}
            onChange={setSortBy}
            options={[
              { value: "pinned", label: "★" },
              { value: "score", label: "Рейтинг" },
              { value: "ping", label: "Пинг" },
            ]}
            className="!p-[2px] [&_button]:!px-2.5 [&_button]:!py-1 [&_button]:!text-[10.5px]"
          />
        }
      >
        <div className="relative">
          <Icon name="search" size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[rgb(var(--rs-muted))]" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Поиск по имени, IP или стране (DE, NL, FI)…"
            aria-label="Поиск серверов"
            className="input !pl-9"
          />
        </div>

        <div className="mt-2.5 flex flex-wrap gap-1.5">
          {PROTO_FILTERS.map((f) => (
            <button
              key={f.key}
              type="button"
              aria-pressed={protoFilter === f.key}
              onClick={() => setProtoFilter(f.key)}
              className={cx("chip", protoFilter === f.key && "is-active")}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="mt-3">
          {filteredServers.length === 0 ? (
            profile.custom_servers.length === 0 ? (
              <EmptyState
                icon="server"
                title="Пул серверов пуст"
                body="Нажмите «Найти и проверить» выше или импортируйте свой URI в карточке ниже. Публичные узлы проверяются на доступность HF, Claude, Telegram и YouTube."
                action={
                  <Button variant="primary" size="sm" icon="search" loading={busy} onClick={props.onDiscover}>
                    Подобрать серверы
                  </Button>
                }
              />
            ) : (
              <EmptyState
                icon="filter"
                title="Ничего не найдено"
                body="По текущему поиску и фильтру серверов нет. Сбросьте фильтры, чтобы увидеть весь пул."
                action={
                  <Button
                    size="sm"
                    variant="ghost"
                    icon="refresh"
                    onClick={() => {
                      setSearch("");
                      setProtoFilter("all");
                    }}
                  >
                    Сбросить фильтры
                  </Button>
                }
              />
            )
          ) : (
            <div className="grid grid-cols-1 gap-2.5 min-[680px]:grid-cols-2">
              {filteredServers.map((node) => {
                const tag = customTag(node.id);
                const selected = profile.preferred_server_tag === tag;
                const ping = pings[tag];
                const lat = ping?.reachable ? ping.latency_ms : (node.last_latency_ms ?? -1);
                const score = node.quality_score ?? 0;
                const tier = tierForScore(score);
                const activeNow = selected || clashProxies.primary_now === tag;
                return (
                  <article key={node.id} className={cx("node-card", activeNow && "is-selected")}>
                    <div className="flex items-center gap-1.5">
                      <Badge tone={tierTone(tier)}>{tier}</Badge>
                      <Badge tone="accent">{protocolLabel(node)}</Badge>
                      <span className="text-[15px] leading-none" aria-hidden="true">
                        {regionFlag(node.region)}
                      </span>
                      <h3 className="min-w-0 flex-1 truncate text-[12.5px] font-bold" title={node.name}>
                        {node.name}
                      </h3>
                      {lat >= 0 && (
                        <span
                          className={cx(
                            "tnum flex-none font-mono text-[11px] font-bold",
                            lat < 180 ? "t-ok" : lat < 400 ? "t-warn" : "t-danger",
                          )}
                        >
                          {lat} мс
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-1.5">
                      <p className="tnum min-w-0 flex-1 truncate font-mono text-[10px] text-[rgb(var(--rs-muted))]">
                        {node.server}:{node.port}
                      </p>
                      <span className="flex flex-none items-center gap-1">
                        {node.verified_hf && <Badge tone="ok">HF</Badge>}
                        {node.verified_claude && <Badge tone="ok">AI</Badge>}
                        {node.verified_telegram && <Badge tone="ok">TG</Badge>}
                        {node.verified_youtube && <Badge tone="ok">YT</Badge>}
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5 border-t border-[rgb(var(--rs-border)/0.6)] pt-2">
                      <IconButton
                        size="sm"
                        icon={node.pinned ? "pin" : "star-outline"}
                        label={node.pinned ? "Открепить" : "Закрепить"}
                        aria-pressed={node.pinned}
                        disabled={busy}
                        onClick={() => props.onTogglePin(node.id)}
                        className={node.pinned ? "!border-[rgb(var(--warn)/0.4)] !text-[rgb(var(--warn))]" : ""}
                      />
                      <IconButton
                        size="sm"
                        icon="copy"
                        label="Копировать URI"
                        onClick={() => {
                          void navigator.clipboard?.writeText(buildShareUri(node));
                          props.onNotify(`URI скопирован: ${node.name}`);
                        }}
                      />
                      <IconButton size="sm" icon="qr" label="QR-код для телефона" onClick={() => setQrNode(node)} />
                      <Button
                        size="xs"
                        variant={activeNow ? "success" : "primary"}
                        disabled={busy}
                        onClick={() => props.onSelectPreferred(tag)}
                        className="ml-auto"
                      >
                        {activeNow ? (
                          <>
                            <Icon name="check" size={12} /> Активен
                          </>
                        ) : (
                          "Выбрать"
                        )}
                      </Button>
                      <IconButton size="sm" variant="danger" icon="trash" label="Удалить сервер" disabled={busy} onClick={() => props.onRemoveServer(node.id)} />
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      </Card>

      {/* --------------------------- Import + Worker ---------------------------- */}
      <div className="rs-grid-wide">
        <Card icon="download" title="Добавить узел / импорт URI">
          <textarea
            value={props.uriInput}
            onChange={(e) => props.setUriInput(e.target.value)}
            rows={3}
            placeholder="vless://, hy2://, tuic://, trojan://, anytls://, ss://, wg://, socks5://, ssh://"
            aria-label="URI сервера или подписки"
            className="input input-mono"
          />
          <div className="mt-2.5 flex gap-2">
            <Button
              block
              icon="clipboard"
              disabled={busy}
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
            >
              Из буфера
            </Button>
            <Button block variant="primary" icon="plus" disabled={busy || !props.uriInput.trim()} onClick={() => props.onImportUris()}>
              Импортировать
            </Button>
          </div>
          <Button block variant="ghost" size="sm" icon="wand" className="mt-2" onClick={props.onOpenRelayWizard}>
            Мастер личного релея (Deno / VPS / SSH)
          </Button>
        </Card>

        <Card
          icon="globe"
          title="WARP и Cloudflare-релеи"
          action={
            <button type="button" className="card-action" aria-expanded={showWorkerDrawer} onClick={() => setShowWorkerDrawer((v) => !v)}>
              {showWorkerDrawer ? "Скрыть" : "Показать"}
            </button>
          }
        >
          {!showWorkerDrawer ? (
            <p className="text-[11.5px] text-[rgb(var(--rs-muted))]">
              Сканирование WARP UDP и региональные ProxyIP-релеи. Раздел развёрнут по умолчанию скрыт, чтобы не
              занимать место.
            </p>
          ) : (
            <div className="flex flex-col gap-3">
              <div className="grid grid-cols-2 gap-2">
                <Button size="sm" icon="globe" disabled={busy} onClick={props.onEdgeScan}>
                  Edge IP
                </Button>
                <Button size="sm" icon="network" disabled={busy} onClick={props.onWarpScan}>
                  WARP UDP
                </Button>
              </div>

              {edgePings.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {edgePings.slice(0, 6).map((e) => (
                    <span
                      key={e.tag}
                      className={cx(
                        "badge",
                        e.reachable ? "badge-ok" : "badge-danger",
                      )}
                    >
                      {e.tag}: {e.reachable ? `${e.latency_ms} мс` : "×"}
                    </span>
                  ))}
                </div>
              )}

              {scan && (
                <p className="rounded-lg bg-[rgb(var(--rs-elevated)/0.6)] px-2.5 py-1.5 text-[10.5px] text-[rgb(var(--rs-muted))]">
                  WARP: проверено <span className="tnum font-bold text-[rgb(var(--rs-text))]">{scan.probed}</span>, найдено{" "}
                  <span className="tnum font-bold t-ok">{scan.endpoints.length}</span> за{" "}
                  <span className="tnum">{scan.duration_ms} мс</span>
                  {scan.skipped_quarantined > 0 ? `, в карантине: ${scan.skipped_quarantined}` : ""}
                </p>
              )}

              <div className="flex flex-col gap-1.5">
                {catalog.relays.map((relay) => {
                  const enabled = profile.extra_worker_relays.includes(relay.id);
                  return (
                    <div key={relay.id} className="list-row !py-2">
                      <Badge tone="accent" className="flex-none">
                        {relay.region}
                      </Badge>
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-[11.5px] font-semibold">{relay.name}</p>
                        <p className="truncate text-[10px] text-[rgb(var(--rs-muted))]">{relay.description}</p>
                      </div>
                      <Switch checked={enabled} onChange={() => props.onToggleRelay(relay)} label={`Релей ${relay.name}`} />
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </Card>
      </div>

      {/* -------------------------------- QR modal ------------------------------- */}
      {qrNode && (
        <Modal
          title={qrNode.name}
          icon="qr"
          width={340}
          onClose={() => setQrNode(null)}
          footer={
            <>
              <Button
                icon="copy"
                onClick={() => {
                  void navigator.clipboard?.writeText(buildShareUri(qrNode));
                  props.onNotify(`URI скопирован: ${qrNode.name}`);
                }}
              >
                Копировать URI
              </Button>
              <Button variant="primary" onClick={() => setQrNode(null)}>
                Закрыть
              </Button>
            </>
          }
        >
          <div className="flex flex-col items-center gap-3 text-center">
            <div className="rounded-2xl bg-white p-3 shadow-inner">
              <img
                src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(renderQrSvg(buildShareUri(qrNode), 4, 2))}`}
                alt={`QR-код сервера ${qrNode.name}`}
                className="h-48 w-48"
              />
            </div>
            <p className="tnum font-mono text-[10.5px] text-[rgb(var(--rs-muted))]">
              {qrNode.server}:{qrNode.port}
            </p>
            <p className="text-[11px] text-[rgb(var(--rs-muted))]">Отсканируйте камерой телефона для импорта узла.</p>
          </div>
        </Modal>
      )}
    </div>
  );
}
