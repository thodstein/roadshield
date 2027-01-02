import { useEffect, useState } from "react";
import { applyLanguage, getLanguage, subscribeLanguage, type UiLanguage } from "../i18n";
import { renderQrSvg } from "../qr";
import { TrafficStatsCard } from "./TrafficStatsCard";
import { Icon } from "./icons";
import { Badge, Button, Card, Field, IconButton, Segmented, ToggleRow, cx } from "./ui";
import type {
  CleanCatalog,
  DailyTraffic,
  DesktopUpdateInfo,
  MasqueStatus,
  NetworkProfile,
  Preset,
  ProfileForm,
  QuarantineEntry,
  ServerPing,
  TunnelStatus,
  UiAccent,
  UiTheme,
  WatchdogStatus,
} from "../types";

const ACCENTS: { id: UiAccent; label: string; dot: string }[] = [
  { id: "sky", label: "Sky", dot: "bg-sky-400" },
  { id: "emerald", label: "Emerald", dot: "bg-emerald-400" },
  { id: "violet", label: "Violet", dot: "bg-violet-400" },
  { id: "amber", label: "Amber", dot: "bg-amber-400" },
];

export function SettingsTab(props: {
  profile: ProfileForm;
  profileSaved: boolean;
  status: TunnelStatus;
  busy: boolean;
  catalog: CleanCatalog;
  smartDnsPings: Record<string, ServerPing>;
  preset: Preset | null;
  showSecrets: boolean;
  setShowSecrets: (fn: (v: boolean) => boolean) => void;
  autostart: boolean;
  onToggleAutostart: (next: boolean) => void;
  theme: UiTheme;
  accent: UiAccent;
  onSetTheme: (t: UiTheme) => void;
  onSetAccent: (a: UiAccent) => void;
  watchdog: WatchdogStatus | null;
  desktopUpdate: DesktopUpdateInfo | null;
  onCheckDesktopUpdate: () => void;
  onInstallDesktopUpdate: () => void;
  onSaveProfile: () => void;
  onLoadProfile: () => void;
  onSetField: <K extends keyof ProfileForm>(key: K, value: ProfileForm[K]) => void;
  onRunPreset: () => void;
  onRegisterWarp: () => void;
  onSetHotkey: (shortcut: string) => void;
  onRunDnsProbe: () => void;
  onAutoSelectBestDns: () => void;
  onSelectSmartDns: (host: string) => void;
  onSetSystemProxy: (mode: "Pac" | "Full" | "EnvOnly" | "Clear") => void;
  onCopyPac: () => void;
  onCopyPsCommand: () => void;
  helloLock: boolean;
  onVerifyHello: () => void;
  onToggleHelloLock: () => void;
  peerHost: string;
  setPeerHost: (v: string) => void;
  syncPin: string;
  setSyncPin: (v: string) => void;
  showPin: boolean;
  setShowPin: (fn: (v: boolean) => boolean) => void;
  showSyncQr: boolean;
  setShowSyncQr: (fn: (v: boolean) => boolean) => void;
  peers: { fullname: string; addresses: string[]; port: number; version: string | null }[];
  syncResult: string;
  onGenPin: () => void;
  onDiscoverPeers: () => void;
  onSyncServer: () => void;
  onSyncClient: () => void;
  onForgetPeer: () => void;
  backupPassword: string;
  setBackupPassword: (v: string) => void;
  backupBlob: string;
  setBackupBlob: (v: string) => void;
  backupPayload: string;
  onExportBackup: () => void;
  onImportBackup: () => void;
  onDownloadRshieldFile: () => void;
  onLoadRshieldFile: (b64: string) => void;
  quarantine: QuarantineEntry[];
  netProfiles: NetworkProfile[];
  showLogs: boolean;
  coreLogs: string[];
  onRefreshLogs: () => void;
  onExportDiagnostics: () => void;
  onClearQuarantine: () => void;
  onClearNetProfiles: () => void;
  onNotify: (msg: string) => void;
  onOpenOnboarding: () => void;
  currentSsid?: string;
  killSwitchActive: boolean;
  onToggleKillSwitch: (next: boolean) => void;
  masqueStatus: MasqueStatus;
  onToggleMasque: (next: boolean) => void;
  onRegisterMasque: () => void;
  trafficStats: DailyTraffic[];
  onResetTrafficStats: () => void;
}) {
  const { profile, catalog, busy, smartDnsPings, watchdog, desktopUpdate } = props;
  const [language, setLanguage] = useState<UiLanguage>(getLanguage());
  useEffect(() => subscribeLanguage(setLanguage), []);

  const syncQrSvg = (() => {
    if (!props.showSyncQr || props.syncPin.length !== 6) return null;
    try {
      const host = props.peerHost.trim() || "192.168.1.10";
      return renderQrSvg(`roadshield-sync://pair?ip=${host}&port=45873&pin=${props.syncPin}`, 4, 2);
    } catch {
      return null;
    }
  })();

  return (
    <div className="stack">
      {/* ============================ Appearance + autopilot ============================ */}
      <div className="rs-grid-wide">
        <Card icon="sparkles" title="Оформление" subtitle="Тема и акцентный цвет интерфейса">
          <Segmented<UiTheme>
            ariaLabel="Тема оформления"
            value={props.theme}
            onChange={props.onSetTheme}
            options={[
              { value: "dark", label: (<span className="inline-flex items-center justify-center gap-1.5"><Icon name="moon" size={14} /> Тёмная</span>) },
              { value: "light", label: (<span className="inline-flex items-center justify-center gap-1.5"><Icon name="sun" size={14} /> Светлая</span>) },
            ]}
          />
          <div className="mt-2.5 grid grid-cols-4 gap-1.5">
            {ACCENTS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => props.onSetAccent(item.id)}
                aria-pressed={props.accent === item.id}
                className={cx(
                  "flex items-center justify-center gap-1.5 rounded-xl border px-2 py-2 text-[11px] font-semibold transition",
                  props.accent === item.id
                    ? "border-[rgb(var(--rs-accent)/0.6)] bg-[rgb(var(--rs-accent)/0.13)] text-[rgb(var(--rs-text))]"
                    : "border-[rgb(var(--rs-border))] bg-[rgb(var(--rs-elevated)/0.5)] text-[rgb(var(--rs-muted))] hover:border-[rgb(var(--rs-accent)/0.4)]",
                )}
              >
                <span className={cx("h-2.5 w-2.5 rounded-full", item.dot)} />
                {item.label}
              </button>
            ))}
          </div>

          <div className="mt-3">
            <div className="mb-1.5 text-[11px] font-semibold text-[rgb(var(--rs-muted))]">Язык интерфейса</div>
            <Segmented<UiLanguage>
              ariaLabel="Язык интерфейса"
              value={language}
              onChange={applyLanguage}
              options={[
                { value: "ru", label: "RU · Русский" },
                { value: "en", label: "EN · English" },
              ]}
            />
          </div>

          <div className="mt-3 flex gap-2">
            <Button variant="primary" block icon="lock" onClick={props.onSaveProfile} disabled={busy}>
              Сохранить (DPAPI)
            </Button>
            <Button block icon="download" onClick={props.onLoadProfile} disabled={busy}>
              Загрузить
            </Button>
            <IconButton
              icon={props.showSecrets ? "eye-off" : "eye"}
              label={props.showSecrets ? "Скрыть секреты" : "Показать секреты"}
              onClick={() => props.setShowSecrets((v) => !v)}
            />
          </div>
          <div className="mt-2.5 flex items-center justify-between gap-2">
            <span className={cx("flex items-center gap-1.5 text-[11px] font-semibold", props.profileSaved ? "t-ok" : "t-warn")}>
              <Icon name={props.profileSaved ? "check-circle" : "alert"} size={14} />
              {props.profileSaved ? "Профиль сохранён (DPAPI)" : "Профиль не сохранён"}
            </span>
            <button type="button" onClick={props.onOpenOnboarding} className="card-action !px-2">
              Мастер запуска
            </button>
          </div>
        </Card>

        <Card icon="bolt" title="Автопилот и обновления">
          <ToggleRow title="Автозапуск с Windows" checked={props.autostart} onChange={props.onToggleAutostart} />
          <ToggleRow
            title="Watchdog"
            subtitle="Автопереключение при деградации канала"
            checked={profile.watchdog_enabled}
            onChange={(v) => props.onSetField("watchdog_enabled", v)}
          />
          <ToggleRow
            title="TLS Fragment"
            subtitle="Фрагментация ClientHello против ТСПУ"
            checked={profile.tls_fragment_enabled}
            onChange={(v) => props.onSetField("tls_fragment_enabled", v)}
          />

          <div className="card-inset mt-2">
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="text-[11.5px] font-bold">Профиль сети</span>
              <select
                value={profile.transport_override}
                onChange={(e) => props.onSetField("transport_override", e.target.value as "auto" | "wifi" | "mobile")}
                aria-label="Профиль транспорта"
                className="input !h-[30px] !w-[128px] !py-1 !text-[11px]"
              >
                <option value="auto">Авто</option>
                <option value="wifi">Wi-Fi</option>
                <option value="mobile">Мобильная</option>
              </select>
            </div>
            {(["wifi_profile", "mobile_profile"] as const).map((key) => {
              const tp = profile[key];
              const label = key === "wifi_profile" ? "Wi-Fi" : "4G/5G";
              const updateTp = (patch: Partial<typeof tp>) => props.onSetField(key, { ...tp, ...patch });
              return (
                <div key={key} className="mb-2 rounded-xl border border-[rgb(var(--rs-border)/0.6)] bg-[rgb(var(--rs-surface)/0.6)] p-2.5 last:mb-0">
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="text-[11.5px] font-bold">{label}</span>
                    <select
                      value={tp.tun_mtu}
                      onChange={(e) => updateTp({ tun_mtu: Number(e.target.value) })}
                      aria-label={`MTU для ${label}`}
                      className="input !h-[28px] !w-[104px] !py-0.5 !text-[10.5px]"
                    >
                      <option value={1280}>MTU 1280</option>
                      <option value={1360}>MTU 1360</option>
                      <option value={1400}>MTU 1400</option>
                    </select>
                  </div>
                  <div className="grid grid-cols-2 gap-x-3 gap-y-1.5">
                    {(
                      [
                        ["block_quic", "Блок QUIC", tp.block_quic],
                        ["ipv4_only_mode", "IPv4-only", tp.ipv4_only_mode],
                        ["fake_ip_enabled", "FakeIP DNS", tp.fake_ip_enabled],
                      ] as const
                    ).map(([key, label, value]) => (
                      <label key={key} className="flex cursor-pointer items-center gap-1.5 text-[10.5px] font-medium text-[rgb(var(--rs-text))]">
                        <input
                          type="checkbox"
                          checked={value}
                          onChange={(e) => updateTp({ [key]: e.target.checked } as Partial<typeof tp>)}
                          className="h-3.5 w-3.5 flex-none"
                        />
                        {label}
                      </label>
                    ))}
                    <label className="flex cursor-pointer items-center gap-1.5 text-[10.5px] font-medium text-[rgb(var(--rs-text))]">
                      <input
                        type="checkbox"
                        checked={tp.dns_routing_mode === "smart_direct_dot"}
                        onChange={(e) => updateTp({ dns_routing_mode: e.target.checked ? "smart_direct_dot" : "tunneled" })}
                        className="h-3.5 w-3.5 flex-none"
                      />
                      Smart DoT
                    </label>
                  </div>
                  <select
                    value={tp.tls_fragment_preset}
                    onChange={(e) => updateTp({ tls_fragment_preset: e.target.value as "clean" | "balanced" | "strong" })}
                    aria-label={`Пресет TLS Fragment для ${label}`}
                    className="input mt-1.5 !py-1 !text-[10.5px]"
                  >
                    <option value="clean">TLS Frag: Чистый (макс. скорость)</option>
                    <option value="balanced">TLS Frag: Баланс (200 мс)</option>
                    <option value="strong">TLS Frag: Жёсткий DPI (RecordFrag)</option>
                  </select>
                </div>
              );
            })}
          </div>

          <ToggleRow
            title="Автоподключение на незнакомом Wi-Fi"
            checked={profile.auto_connect_untrusted_wifi}
            onChange={(v) => props.onSetField("auto_connect_untrusted_wifi", v)}
          />
          {profile.auto_connect_untrusted_wifi && (
            <div className="mt-1 flex gap-2">
              <input
                value={profile.trusted_wifi_ssids}
                onChange={(e) => props.onSetField("trusted_wifi_ssids", e.target.value)}
                placeholder="Доверенные SSID через запятую"
                aria-label="Доверенные Wi-Fi SSID"
                className="input flex-1"
              />
              {props.currentSsid && (
                <Button
                  size="sm"
                  icon="wifi"
                  onClick={() => {
                    const items = profile.trusted_wifi_ssids.split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
                    if (props.currentSsid && !items.some((s) => s.toLowerCase() === props.currentSsid?.toLowerCase())) {
                      props.onSetField("trusted_wifi_ssids", [...items, props.currentSsid].join(", "));
                    }
                  }}
                >
                  + Wi-Fi
                </Button>
              )}
            </div>
          )}

          <ToggleRow
            title="Kill Switch"
            subtitle="Правила Windows Firewall (требуется UAC)"
            checked={props.killSwitchActive}
            onChange={props.onToggleKillSwitch}
          />

          <div className="mt-1 grid grid-cols-2 gap-2">
            <Field label="Горячая клавиша">
              <select value={profile.global_hotkey} onChange={(e) => props.onSetHotkey(e.target.value)} className="input">
                <option value="Control+Alt+R">Ctrl+Alt+R</option>
                <option value="Control+Shift+V">Ctrl+Shift+V</option>
                <option value="Alt+Shift+R">Alt+Shift+R</option>
                <option value="">Выкл</option>
              </select>
            </Field>
            <Field label="Автообновление подписок">
              <select
                value={profile.auto_refresh_hours}
                onChange={(e) => props.onSetField("auto_refresh_hours", Number(e.target.value))}
                className="input"
              >
                <option value={0}>Выкл</option>
                <option value={6}>6 ч</option>
                <option value={12}>12 ч</option>
                <option value={24}>24 ч</option>
              </select>
            </Field>
          </div>

          <div className="mt-2 flex gap-2">
            <Button block icon="refresh" disabled={busy} onClick={props.onCheckDesktopUpdate}>
              Проверить обновление
            </Button>
            {desktopUpdate?.available && desktopUpdate.manifest && (
              <Button block variant="primary" icon="download" disabled={busy} onClick={props.onInstallDesktopUpdate}>
                Установить v{desktopUpdate.manifest.version}
              </Button>
            )}
          </div>
          {watchdog?.events && watchdog.events.length > 0 && (
            <p className="tnum mt-2 truncate rounded-lg bg-[rgb(var(--rs-elevated)/0.6)] px-2.5 py-1.5 font-mono text-[9.5px] text-[rgb(var(--rs-muted))]">
              Watchdog: {watchdog.events[watchdog.events.length - 1]}
            </p>
          )}
        </Card>
      </div>

      {/* ================================ DNS + channels =============================== */}
      <div className="rs-grid-wide">
        <Card icon="globe" title="Smart DNS" subtitle="DoH / DoT / DoQ резолверы без Cloudflare">
          <div className="mb-2.5 flex gap-2">
            <Button size="sm" variant="primary" icon="bolt" onClick={props.onAutoSelectBestDns} disabled={busy}>
              Лучший DNS
            </Button>
            <Button size="sm" icon="activity" onClick={props.onRunDnsProbe} disabled={busy}>
              Пинг DNS
            </Button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {catalog.smart_dns.map((dns) => {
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
                  {dns.title}
                  {ping ? (
                    <span className="tnum opacity-80">{ping.reachable ? `${ping.latency_ms} мс` : "×"}</span>
                  ) : null}
                </button>
              );
            })}
          </div>

          <div className="mt-3 flex gap-2">
            <input
              value={profile.smart_dns_host}
              onChange={(e) => props.onSetField("smart_dns_host", e.target.value)}
              placeholder="https://, tls://, quic://"
              aria-label="Основной Smart DNS"
              className="input flex-1"
            />
            <Button variant="primary" disabled={busy} onClick={() => props.onSelectSmartDns(profile.smart_dns_host)}>
              Применить
            </Button>
          </div>
          <Field label="Fallback DNS" className="mt-2">
            <input
              value={profile.fallback_dns_host}
              onChange={(e) => props.onSetField("fallback_dns_host", e.target.value)}
              aria-label="Резервный DNS"
              className="input"
            />
          </Field>
          <Field label="Clash API secret" className="mt-2">
            <input
              type={props.showSecrets ? "text" : "password"}
              value={profile.clash_secret}
              onChange={(e) => props.onSetField("clash_secret", e.target.value)}
              placeholder="Секрет локального Clash API"
              className="input input-mono"
              autoComplete="off"
            />
          </Field>
          <div className="mt-2 grid grid-cols-2 gap-2">
            <Field label="Proxy user">
              <input value={profile.hotspot_user} onChange={(e) => props.onSetField("hotspot_user", e.target.value)} className="input" autoComplete="off" />
            </Field>
            <Field label="Proxy password">
              <input
                type={props.showSecrets ? "text" : "password"}
                value={profile.hotspot_password}
                onChange={(e) => props.onSetField("hotspot_password", e.target.value)}
                className="input"
                autoComplete="new-password"
              />
            </Field>
          </div>
          <div className="mt-3 flex flex-wrap gap-1.5">
            <Button size="xs" onClick={() => props.onSetSystemProxy("Pac")}>PAC</Button>
            <Button size="xs" onClick={() => props.onSetSystemProxy("Full")}>Full</Button>
            <Button size="xs" onClick={() => props.onSetSystemProxy("EnvOnly")}>Env</Button>
            <Button size="xs" variant="danger" onClick={() => props.onSetSystemProxy("Clear")}>Выкл</Button>
            <Button size="xs" icon="copy" onClick={props.onCopyPac}>Коп. PAC</Button>
            <Button size="xs" icon="terminal" onClick={props.onCopyPsCommand}>Коп. PS</Button>
          </div>
        </Card>

        <div className="flex min-w-0 flex-col gap-4">
          <Card icon="globe" title="Cloudflare Worker">
            <div className="flex flex-col gap-2">
              <Field label="Worker domain (SNI / Host)">
                <input value={profile.worker_domain} onChange={(e) => props.onSetField("worker_domain", e.target.value)} placeholder="roadshield-relay.workers.dev" className="input" />
              </Field>
              <Field label="Edge IP">
                <input value={profile.worker_server} onChange={(e) => props.onSetField("worker_server", e.target.value)} placeholder="103.31.4.1" className="input input-mono" />
              </Field>
              <Field label="Worker UUID">
                <input
                  type={props.showSecrets ? "text" : "password"}
                  value={profile.worker_uuid}
                  onChange={(e) => props.onSetField("worker_uuid", e.target.value)}
                  className="input input-mono"
                  autoComplete="off"
                />
              </Field>
              <Field label="Основной ProxyIP">
                <input value={profile.proxy_ip} onChange={(e) => props.onSetField("proxy_ip", e.target.value)} placeholder="host:port или IP" className="input input-mono" />
              </Field>
            </div>
          </Card>

          <Card
            icon="key"
            title="WARP + AmneziaWG"
            action={
              <div className="flex gap-1.5">
                <Button size="xs" variant="primary" icon="plus" disabled={busy} onClick={props.onRegisterWarp}>
                  Новый WARP
                </Button>
                <Button size="xs" icon="wand" disabled={busy} onClick={props.onRunPreset}>
                  Пресет
                </Button>
              </div>
            }
          >
            <div className="flex flex-col gap-2">
              <input
                type={props.showSecrets ? "text" : "password"}
                value={profile.warp_private_key}
                onChange={(e) => props.onSetField("warp_private_key", e.target.value)}
                placeholder="WARP private key"
                aria-label="WARP private key"
                className="input input-mono"
                autoComplete="off"
              />
              <input
                value={profile.warp_ipv6}
                onChange={(e) => props.onSetField("warp_ipv6", e.target.value)}
                placeholder="WARP IPv6"
                aria-label="WARP IPv6"
                className="input input-mono"
              />
              <div className="flex gap-2">
                <input
                  value={profile.warp_server}
                  onChange={(e) => props.onSetField("warp_server", e.target.value)}
                  placeholder="Endpoint"
                  aria-label="WARP endpoint"
                  className="input flex-1 input-mono"
                />
                <input
                  type="number"
                  value={profile.warp_port}
                  onChange={(e) => props.onSetField("warp_port", Number(e.target.value))}
                  aria-label="WARP порт"
                  className="input !w-20 input-mono"
                />
              </div>
              {props.preset && (
                <p className="tnum text-[10.5px] text-[rgb(var(--rs-muted))]">
                  jc={props.preset.jc} · jmin={props.preset.jmin} · jmax={props.preset.jmax} · s1={props.preset.s1} · s2={props.preset.s2} · h1–h4=
                  {props.preset.h1},{props.preset.h2},{props.preset.h3},{props.preset.h4}
                </p>
              )}
            </div>
          </Card>

          <Card
            icon="globe"
            title="WARP MASQUE (TCP/443)"
            subtitle="usque sidecar · SOCKS5 через TCP/443 (HTTP/2)"
            action={
              <Button size="xs" variant="primary" icon="download" disabled={busy} onClick={props.onRegisterMasque}>
                Зарегистрировать MASQUE
              </Button>
            }
          >
            <ToggleRow
              title="WARP MASQUE"
              subtitle="Добавляет канал warp-masque-out в авто-пул (исключается в режиме «Без Cloudflare»)"
              checked={profile.warp_masque_enabled}
              onChange={props.onToggleMasque}
              disabled={busy}
            />
            <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
              <Badge tone={props.masqueStatus.running ? "ok" : props.masqueStatus.registered ? "accent" : "neutral"}>
                {props.masqueStatus.running
                  ? `Запущен · 127.0.0.1:${props.masqueStatus.port}`
                  : props.masqueStatus.registered
                    ? "Зарегистрирован"
                    : "Не зарегистрирован"}
              </Badge>
              <Badge tone={props.masqueStatus.enabled ? "accent" : "neutral"}>
                {props.masqueStatus.enabled ? "Включён" : "Выключен"}
              </Badge>
            </div>
            {props.masqueStatus.last_error && (
              <p className="tnum mt-2 break-all rounded-lg bg-[rgb(var(--rs-elevated)/0.6)] px-2.5 py-1.5 font-mono text-[9.5px] text-[rgb(var(--rs-muted))]">
                {props.masqueStatus.last_error}
              </p>
            )}
          </Card>
        </div>
      </div>

      {/* ============================ Security + data + logs =========================== */}
      <div className="rs-grid-wide">
        <Card icon="lock" title="Безопасность и синхронизация" subtitle="Windows Hello, mTLS-пара и .rshield">
          <div className="flex flex-wrap gap-1.5">
            <Button size="sm" icon="shield-check" onClick={props.onVerifyHello}>Проверить Hello</Button>
            <Button size="sm" variant={props.helloLock ? "danger" : "primary"} icon="lock" onClick={props.onToggleHelloLock}>
              {props.helloLock ? "Снять Hello-лок" : "Вкл. Hello-лок"}
            </Button>
          </div>

          <div className="mt-3 flex flex-col gap-2">
            <div className="flex gap-2">
              <input value={props.peerHost} onChange={(e) => props.setPeerHost(e.target.value)} placeholder="IP телефона" aria-label="IP телефона" className="input flex-1 input-mono" />
              <input
                type={props.showPin ? "text" : "password"}
                value={props.syncPin}
                onChange={(e) => props.setSyncPin(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="PIN"
                inputMode="numeric"
                maxLength={6}
                aria-label="6-значный PIN"
                className="input !w-[84px] text-center input-mono"
              />
              <IconButton icon={props.showPin ? "eye-off" : "eye"} label={props.showPin ? "Скрыть PIN" : "Показать PIN"} onClick={() => props.setShowPin((v) => !v)} />
              <Button icon="key" onClick={props.onGenPin} aria-label="Сгенерировать PIN">PIN</Button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <Button size="xs" icon="search" onClick={props.onDiscoverPeers}>Поиск</Button>
              <Button size="xs" icon="smartphone" onClick={props.onSyncServer}>Ждать тел.</Button>
              <Button size="xs" icon="laptop" onClick={props.onSyncClient}>К ПК</Button>
              <Button size="xs" icon="qr" disabled={props.syncPin.length !== 6} onClick={() => props.setShowSyncQr((v) => !v)}>
                QR
              </Button>
              <Button size="xs" variant="danger" icon="trash" onClick={props.onForgetPeer}>Забыть</Button>
            </div>

            {syncQrSvg && (
              <div className="flex flex-col items-center gap-2 rounded-2xl border border-[rgb(var(--rs-border))] bg-white p-3">
                <img src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(syncQrSvg)}`} alt="QR сопряжения" className="h-40 w-40" />
                <p className="text-[10.5px] font-semibold text-slate-700">Отсканируйте камерой телефона</p>
              </div>
            )}

            {props.peers.map((peer) => (
              <button
                key={peer.fullname}
                type="button"
                onClick={() => props.setPeerHost(peer.addresses[0] ?? props.peerHost)}
                className="list-row w-full !text-left"
              >
                <Icon name="smartphone" size={15} className="flex-none t-accent" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[11.5px] font-semibold">{peer.fullname}</span>
                  <span className="tnum block truncate font-mono text-[10px] text-[rgb(var(--rs-muted))]">
                    {peer.addresses.join(", ")}:{peer.port}
                    {peer.version ? ` · v${peer.version}` : ""}
                  </span>
                </span>
                <Icon name="chevron-right" size={15} className="flex-none text-[rgb(var(--rs-muted))]" />
              </button>
            ))}
            {props.syncResult && (
              <p className="tnum break-all rounded-lg bg-[rgb(var(--rs-elevated)/0.6)] px-2.5 py-1.5 font-mono text-[9.5px] text-[rgb(var(--rs-muted))]">
                {props.syncResult}
              </p>
            )}
          </div>

          <div className="mt-3 border-t border-[rgb(var(--rs-border)/0.7)] pt-3">
            <div className="flex gap-2">
              <input
                type="password"
                value={props.backupPassword}
                onChange={(e) => props.setBackupPassword(e.target.value)}
                placeholder="Пароль .rshield"
                aria-label="Пароль контейнера .rshield"
                className="input flex-1"
                autoComplete="new-password"
              />
              <Button icon="upload" onClick={props.onExportBackup}>Экспорт</Button>
              <Button icon="download" onClick={props.onImportBackup}>Импорт</Button>
            </div>
            <div className="mt-2 flex gap-2">
              <Button block size="sm" icon="download" disabled={!props.backupBlob.trim()} onClick={props.onDownloadRshieldFile}>
                Сохранить .rshield
              </Button>
              <label className="btn btn-sm flex-1 cursor-pointer">
                <Icon name="upload" size={14} />
                Открыть .rshield
                <input
                  type="file"
                  accept=".rshield,application/octet-stream"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    e.target.value = "";
                    if (!file) return;
                    void file.arrayBuffer().then((buf) => {
                      const bytes = new Uint8Array(buf);
                      let bin = "";
                      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
                      props.onLoadRshieldFile(btoa(bin));
                    });
                  }}
                />
              </label>
            </div>
            {(props.backupBlob || props.backupPayload) && (
              <textarea
                value={props.backupBlob}
                onChange={(e) => props.setBackupBlob(e.target.value)}
                rows={2}
                placeholder="base64 .rshield"
                aria-label="base64 контейнера .rshield"
                className="input input-mono mt-2 !text-[9.5px]"
              />
            )}
          </div>
        </Card>

        <div className="flex min-w-0 flex-col gap-4">
          <Card
            icon="terminal"
            title="Логи ядра и карантин"
            action={
              <div className="flex gap-1.5">
                <Button size="xs" icon="terminal" onClick={props.onRefreshLogs}>Логи</Button>
                <Button size="xs" variant="danger" icon="trash" onClick={props.onClearQuarantine}>
                  Сброс ({props.quarantine.length})
                </Button>
              </div>
            }
          >
            {props.netProfiles.length > 0 && (
              <p className="mb-2 text-[11px] text-[rgb(var(--rs-muted))]">
                Сетей в памяти: <span className="tnum font-bold">{props.netProfiles.length}</span>{" "}
                <button type="button" onClick={props.onClearNetProfiles} className="card-action !px-1 !py-0 underline">
                  очистить
                </button>
              </p>
            )}
            {props.quarantine.length > 0 && (
              <div className="mb-2 flex max-h-24 flex-col gap-1 overflow-y-auto">
                {props.quarantine.map((q) => (
                  <div key={q.address} className="list-row !py-1.5">
                    <Icon name="alert" size={13} className="flex-none t-warn" />
                    <span className="tnum min-w-0 flex-1 truncate font-mono text-[10px]">{q.address}</span>
                    <span className="min-w-0 flex-none truncate text-[9.5px] text-[rgb(var(--rs-muted))]">{q.reason}</span>
                  </div>
                ))}
              </div>
            )}
            {props.showLogs ? (
              <div className="flex flex-col gap-2">
                <pre className="code-block max-h-44">{props.coreLogs.length > 0 ? props.coreLogs.join("\n") : "Логов пока нет"}</pre>
                <Button
                  block
                  size="sm"
                  icon="copy"
                  onClick={() => {
                    void navigator.clipboard?.writeText(props.coreLogs.join("\n"));
                    props.onNotify("Логи скопированы");
                  }}
                >
                  Копировать логи
                </Button>
                <Button block size="sm" icon="terminal" onClick={props.onExportDiagnostics}>
                  Экспорт диагностики (без секретов)
                </Button>
              </div>
            ) : (
              <p className="text-[11.5px] text-[rgb(var(--rs-muted))]">
                Логи ядра маскируются и хранятся в кольцевом буфере. Нажмите «Логи», чтобы запросить последние строки у
                службы.
              </p>
            )}
          </Card>

          <TrafficStatsCard stats={props.trafficStats} onReset={props.onResetTrafficStats} />
        </div>
      </div>
    </div>
  );
}
