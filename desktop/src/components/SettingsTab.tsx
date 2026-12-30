import { renderQrSvg } from "../qr";
import { TrafficStatsCard } from "./TrafficStatsCard";
import type {
  CleanCatalog,
  DailyTraffic,
  DesktopUpdateInfo,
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
  onClearQuarantine: () => void;
  onClearNetProfiles: () => void;
  onNotify: (msg: string) => void;
  onOpenOnboarding: () => void;
  currentSsid?: string;
  killSwitchActive: boolean;
  onToggleKillSwitch: (next: boolean) => void;
  trafficStats: DailyTraffic[];
  onResetTrafficStats: () => void;
}) {
  const { profile, catalog, busy, smartDnsPings, watchdog, desktopUpdate } = props;

  const syncQrSvg = (() => {
    if (!props.showSyncQr || props.syncPin.length !== 6) return null;
    try {
      const host = props.peerHost.trim() || "192.168.1.10";
      return renderQrSvg(`roadshield-sync://pair?ip=${host}&port=45873&pin=${props.syncPin}`, 4, 2);
    } catch {
      return null;
    }
  })();

  const accents: { id: UiAccent; label: string; dot: string }[] = [
    { id: "sky", label: "Sky", dot: "bg-sky-400" },
    { id: "emerald", label: "Emerald", dot: "bg-emerald-400" },
    { id: "violet", label: "Violet", dot: "bg-violet-400" },
    { id: "amber", label: "Amber", dot: "bg-amber-400" },
  ];

  return (
    <div className="flex flex-1 flex-col gap-2.5 overflow-y-auto pr-0.5 text-[11px]">
      <div className="rs-grid-wide">
        <section className="rs-card space-y-2">
          <h2 className="text-xs font-semibold text-rs-text">Оформление (Obsidian Telemetry 2.0)</h2>
          <div className="flex gap-1.5">
            <button
              type="button"
              onClick={() => props.onSetTheme("dark")}
              className={`flex-1 rounded-lg px-2 py-1 text-[10px] font-medium transition ${
                props.theme === "dark" ? "bg-rs-accent text-slate-950" : "border border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              Тёмная
            </button>
            <button
              type="button"
              onClick={() => props.onSetTheme("light")}
              className={`flex-1 rounded-lg px-2 py-1 text-[10px] font-medium transition ${
                props.theme === "light" ? "bg-rs-accent text-slate-950" : "border border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              Светлая
            </button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {accents.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => props.onSetAccent(item.id)}
                className={`flex flex-1 items-center justify-center gap-1 rounded-lg border px-2 py-1 text-[10px] transition ${
                  props.accent === item.id
                    ? "border-rs-accent bg-rs-accent/15 font-semibold text-rs-text"
                    : "border-rs-border bg-rs-elevated text-rs-muted"
                }`}
              >
                <span className={`h-2 w-2 rounded-full ${item.dot}`} />
                {item.label}
              </button>
            ))}
          </div>
          <div className="flex gap-1.5 pt-1">
            <button type="button" onClick={props.onSaveProfile} disabled={busy} className="rs-btn-primary flex-1">Сохранить (DPAPI)</button>
            <button type="button" onClick={props.onLoadProfile} disabled={busy} className="rs-btn flex-1">Загрузить</button>
            <button type="button" onClick={() => props.setShowSecrets((v) => !v)} className="rs-btn">{props.showSecrets ? "🙈" : "👁"}</button>
          </div>
          <div className="flex items-center justify-between text-[10px]">
            <span className={props.profileSaved ? "text-rs-green" : "text-rs-yellow"}>
              {props.profileSaved ? "Профиль сохранён (DPAPI)" : "Профиль не сохранён"}
            </span>
            <button type="button" onClick={props.onOpenOnboarding} className="text-rs-accent underline">
              Мастер запуска
            </button>
          </div>
        </section>

        <section className="rs-card space-y-1.5">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold text-rs-text">Автопилот, обфускация и обновления</h2>
          </div>
          <label className="flex items-center justify-between text-[10px] text-rs-text">
            <span>Автозапуск с Windows</span>
            <input type="checkbox" checked={props.autostart} onChange={(e) => props.onToggleAutostart(e.target.checked)} className="accent-sky-400" />
          </label>
          <label className="flex items-center justify-between text-[10px] text-rs-text">
            <span>Watchdog (автопереключение)</span>
            <input type="checkbox" checked={profile.watchdog_enabled} onChange={(e) => props.onSetField("watchdog_enabled", e.target.checked)} className="accent-sky-400" />
          </label>
          <label className="flex items-center justify-between text-[10px] text-rs-text">
            <span>TLS Fragment (анти-ТСПУ)</span>
            <input type="checkbox" checked={profile.tls_fragment_enabled} onChange={(e) => props.onSetField("tls_fragment_enabled", e.target.checked)} className="accent-sky-400" />
          </label>
          <div className="space-y-1.5 rounded-xl border border-rs-border bg-rs-elevated/40 p-2">
            <div className="flex items-center justify-between">
              <span className="text-[10px] font-semibold text-rs-text">Профиль сети (Wi-Fi / 4G-5G)</span>
              <select
                value={profile.transport_override}
                onChange={(e) => props.onSetField("transport_override", e.target.value as "auto" | "wifi" | "mobile")}
                className="rs-input w-28 py-0.5 text-[10px]"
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
                <div key={key} className="space-y-1 rounded-lg border border-rs-border/60 bg-rs-surface/70 p-1.5 text-[10px]">
                  <div className="flex items-center justify-between font-semibold text-rs-text">
                    <span>{label}</span>
                    <select
                      value={tp.tun_mtu}
                      onChange={(e) => updateTp({ tun_mtu: Number(e.target.value) })}
                      className="rs-input w-24 py-0.5 text-[9px]"
                    >
                      <option value={1280}>MTU 1280</option>
                      <option value={1360}>MTU 1360</option>
                      <option value={1400}>MTU 1400</option>
                    </select>
                  </div>
                  <div className="grid grid-cols-2 gap-1 text-[9px] text-rs-muted">
                    <label className="flex items-center gap-1">
                      <input type="checkbox" checked={tp.block_quic} onChange={(e) => updateTp({ block_quic: e.target.checked })} className="accent-sky-400" />
                      Блок QUIC
                    </label>
                    <label className="flex items-center gap-1">
                      <input type="checkbox" checked={tp.ipv4_only_mode} onChange={(e) => updateTp({ ipv4_only_mode: e.target.checked })} className="accent-sky-400" />
                      IPv4-only
                    </label>
                    <label className="flex items-center gap-1">
                      <input type="checkbox" checked={tp.fake_ip_enabled} onChange={(e) => updateTp({ fake_ip_enabled: e.target.checked })} className="accent-sky-400" />
                      FakeIP DNS
                    </label>
                    <label className="flex items-center gap-1">
                      <input
                        type="checkbox"
                        checked={tp.dns_routing_mode === "smart_direct_dot"}
                        onChange={(e) => updateTp({ dns_routing_mode: e.target.checked ? "smart_direct_dot" : "tunneled" })}
                        className="accent-sky-400"
                      />
                      Smart DoT
                    </label>
                  </div>
                  <select
                    value={tp.tls_fragment_preset}
                    onChange={(e) => updateTp({ tls_fragment_preset: e.target.value as "clean" | "balanced" | "strong" })}
                    className="rs-input w-full py-0.5 text-[9px]"
                  >
                    <option value="clean">TLS Frag: Чистый (макс. скорость)</option>
                    <option value="balanced">TLS Frag: Баланс (200 мс)</option>
                    <option value="strong">TLS Frag: Жёсткий DPI (RecordFrag)</option>
                  </select>
                </div>
              );
            })}
          </div>
          <label className="flex items-center justify-between text-[10px] text-rs-text">
            <span>Автоподключение на незнакомом Wi-Fi</span>
            <input type="checkbox" checked={profile.auto_connect_untrusted_wifi} onChange={(e) => props.onSetField("auto_connect_untrusted_wifi", e.target.checked)} className="accent-sky-400" />
          </label>
          {profile.auto_connect_untrusted_wifi && (
            <div className="flex gap-1">
              <input
                value={profile.trusted_wifi_ssids}
                onChange={(e) => props.onSetField("trusted_wifi_ssids", e.target.value)}
                placeholder="Доверенные SSID (через запятую)"
                className="rs-input flex-1 text-[10px]"
              />
              {props.currentSsid && (
                <button
                  type="button"
                  onClick={() => {
                    const items = profile.trusted_wifi_ssids.split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
                    if (props.currentSsid && !items.some((s) => s.toLowerCase() === props.currentSsid?.toLowerCase())) {
                      props.onSetField("trusted_wifi_ssids", [...items, props.currentSsid].join(", "));
                    }
                  }}
                  className="rs-btn shrink-0 text-[9px]"
                >
                  + Wi-Fi
                </button>
              )}
            </div>
          )}
          <label className="flex items-center justify-between text-[10px] text-rs-text">
            <span>Kill Switch (Windows Firewall, UAC)</span>
            <input type="checkbox" checked={props.killSwitchActive} onChange={(e) => props.onToggleKillSwitch(e.target.checked)} className="accent-rose-500" />
          </label>
          <label className="flex items-center justify-between text-[10px] text-rs-text">
            <span>Глобальная клавиша</span>
            <select
              value={profile.global_hotkey}
              onChange={(e) => props.onSetHotkey(e.target.value)}
              className="rs-input w-36 py-0.5 text-[10px]"
            >
              <option value="Control+Alt+R">Ctrl+Alt+R</option>
              <option value="Control+Shift+V">Ctrl+Shift+V</option>
              <option value="Alt+Shift+R">Alt+Shift+R</option>
              <option value="">Выкл</option>
            </select>
          </label>
          <label className="flex items-center justify-between text-[10px] text-rs-text">
            <span>Автообновление подписок</span>
            <select
              value={profile.auto_refresh_hours}
              onChange={(e) => props.onSetField("auto_refresh_hours", Number(e.target.value))}
              className="rs-input w-24 py-0.5 text-[10px]"
            >
              <option value={0}>Выкл</option>
              <option value={6}>6 ч</option>
              <option value={12}>12 ч</option>
              <option value={24}>24 ч</option>
            </select>
          </label>
          <div className="flex gap-1.5 pt-1">
            <button type="button" disabled={busy} onClick={props.onCheckDesktopUpdate} className="rs-btn flex-1 text-[10px]">
              Проверить обновление
            </button>
            {desktopUpdate?.available && desktopUpdate.manifest && (
              <button type="button" disabled={busy} onClick={props.onInstallDesktopUpdate} className="rs-btn-primary flex-1 text-[10px]">
                Установить v{desktopUpdate.manifest.version}
              </button>
            )}
          </div>
          {watchdog?.events && watchdog.events.length > 0 && (
            <p className="truncate font-mono text-[9px] text-rs-muted">
              Watchdog: {watchdog.events[watchdog.events.length - 1]}
            </p>
          )}
        </section>
      </div>

      <div className="rs-grid-wide">
        <section className="rs-card space-y-1.5">
          <div className="flex items-center justify-between gap-1">
            <h2 className="text-xs font-semibold text-rs-text">Smart DNS (DoH / DoT / DoQ)</h2>
            <div className="flex gap-1">
              <button type="button" onClick={props.onAutoSelectBestDns} disabled={busy} className="rs-btn-primary py-0.5 text-[10px]">
                Лучший DNS
              </button>
              <button type="button" onClick={props.onRunDnsProbe} disabled={busy} className="rs-btn py-0.5 text-[10px]">
                Пинг DNS
              </button>
            </div>
          </div>
          <div className="flex flex-wrap gap-1">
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
                  className={`rounded border px-2 py-0.5 text-[9px] transition ${
                    active
                      ? "border-rs-accent bg-rs-accent font-semibold text-slate-950"
                      : "border-rs-border bg-rs-elevated text-rs-text hover:border-rs-accent/50"
                  }`}
                >
                  {dns.title}
                  {ping ? (ping.reachable ? ` • ${ping.latency_ms}мс` : " • ×") : ""}
                </button>
              );
            })}
          </div>
          <div className="flex gap-1">
            <input value={profile.smart_dns_host} onChange={(e) => props.onSetField("smart_dns_host", e.target.value)} placeholder="https://, tls://, quic://" className="rs-input flex-1" />
            <button type="button" onClick={() => props.onSelectSmartDns(profile.smart_dns_host)} disabled={busy} className="rs-btn-primary">
              Применить
            </button>
          </div>
          <label className="flex items-center justify-between gap-2 text-[10px] text-rs-muted">
            <span>Fallback DNS</span>
            <input value={profile.fallback_dns_host} onChange={(e) => props.onSetField("fallback_dns_host", e.target.value)} className="rs-input w-44 text-[10px]" />
          </label>
          <input type={props.showSecrets ? "text" : "password"} value={profile.clash_secret} onChange={(e) => props.onSetField("clash_secret", e.target.value)} placeholder="Clash API secret" className="rs-input font-mono" />
          <div className="flex gap-1">
            <input value={profile.hotspot_user} onChange={(e) => props.onSetField("hotspot_user", e.target.value)} placeholder="Proxy user" className="rs-input" />
            <input type={props.showSecrets ? "text" : "password"} value={profile.hotspot_password} onChange={(e) => props.onSetField("hotspot_password", e.target.value)} placeholder="Proxy pass" className="rs-input" />
          </div>
          <div className="flex flex-wrap gap-1 pt-0.5">
            <button type="button" onClick={() => props.onSetSystemProxy("Pac")} className="rs-btn">PAC</button>
            <button type="button" onClick={() => props.onSetSystemProxy("Full")} className="rs-btn">Full</button>
            <button type="button" onClick={() => props.onSetSystemProxy("EnvOnly")} className="rs-btn">Env</button>
            <button type="button" onClick={() => props.onSetSystemProxy("Clear")} className="rs-btn">Выкл</button>
            <button type="button" onClick={props.onCopyPac} className="rs-btn">Коп. PAC</button>
            <button type="button" onClick={props.onCopyPsCommand} className="rs-btn">Коп. PS</button>
          </div>
        </section>

        <div className="flex flex-col gap-2.5">
          <section className="rs-card space-y-1.5">
            <h2 className="text-xs font-semibold text-rs-text">Cloudflare Worker</h2>
            <input value={profile.worker_domain} onChange={(e) => props.onSetField("worker_domain", e.target.value)} placeholder="Worker domain (SNI/Host)" className="rs-input" />
            <input value={profile.worker_server} onChange={(e) => props.onSetField("worker_server", e.target.value)} placeholder="Edge IP (103.31.4.1)" className="rs-input" />
            <input type={props.showSecrets ? "text" : "password"} value={profile.worker_uuid} onChange={(e) => props.onSetField("worker_uuid", e.target.value)} placeholder="Worker UUID" className="rs-input font-mono" />
            <input value={profile.proxy_ip} onChange={(e) => props.onSetField("proxy_ip", e.target.value)} placeholder="Основной ProxyIP" className="rs-input" />
          </section>

          <section className="rs-card space-y-1.5">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold text-rs-text">WARP + AmneziaWG</h2>
              <div className="flex gap-1">
                <button type="button" onClick={props.onRegisterWarp} disabled={busy} className="rs-btn-primary py-0.5 text-[10px]">Новый WARP</button>
                <button type="button" onClick={props.onRunPreset} className="rs-btn py-0.5 text-[10px]">Пресет</button>
              </div>
            </div>
            <input type={props.showSecrets ? "text" : "password"} value={profile.warp_private_key} onChange={(e) => props.onSetField("warp_private_key", e.target.value)} placeholder="WARP private key" className="rs-input font-mono" />
            <input value={profile.warp_ipv6} onChange={(e) => props.onSetField("warp_ipv6", e.target.value)} placeholder="WARP IPv6" className="rs-input font-mono" />
            <div className="flex gap-1">
              <input value={profile.warp_server} onChange={(e) => props.onSetField("warp_server", e.target.value)} placeholder="Endpoint" className="rs-input flex-1" />
              <input type="number" value={profile.warp_port} onChange={(e) => props.onSetField("warp_port", Number(e.target.value))} className="rs-input w-20" />
            </div>
            {props.preset && <p className="text-[10px] text-rs-muted">jc={props.preset.jc}, jmin={props.preset.jmin}, jmax={props.preset.jmax}</p>}
          </section>
        </div>
      </div>

      <div className="rs-grid-wide">
        <section className="rs-card space-y-1.5">
          <h2 className="text-xs font-semibold text-rs-text">Безопасность и синхронизация</h2>
          <div className="flex flex-wrap gap-1">
            <button type="button" onClick={props.onVerifyHello} className="rs-btn">Проверить Hello</button>
            <button type="button" onClick={props.onToggleHelloLock} className="rs-btn">
              {props.helloLock ? "Снять Hello-лок" : "Вкл. Hello-лок"}
            </button>
          </div>
          <div className="flex gap-1">
            <input value={props.peerHost} onChange={(e) => props.setPeerHost(e.target.value)} placeholder="IP телефона" className="rs-input flex-1" />
            <input type={props.showPin ? "text" : "password"} value={props.syncPin} onChange={(e) => props.setSyncPin(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="PIN" className="rs-input w-20 font-mono" />
            <button type="button" onClick={() => props.setShowPin((v) => !v)} className="rs-btn">{props.showPin ? "🙈" : "👁"}</button>
            <button type="button" onClick={props.onGenPin} className="rs-btn">PIN</button>
          </div>
          <div className="flex flex-wrap gap-1">
            <button type="button" onClick={props.onDiscoverPeers} className="rs-btn">Поиск</button>
            <button type="button" onClick={props.onSyncServer} className="rs-btn">Ждать тел.</button>
            <button type="button" onClick={props.onSyncClient} className="rs-btn">К ПК</button>
            <button type="button" onClick={() => props.setShowSyncQr((v) => !v)} disabled={props.syncPin.length !== 6} className="rs-btn">QR</button>
            <button type="button" onClick={props.onForgetPeer} className="rs-btn text-rs-red">Забыть</button>
          </div>
          {syncQrSvg && (
            <div className="flex flex-col items-center gap-1 rounded-xl bg-white p-2">
              <img src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(syncQrSvg)}`} alt="QR сопряжения" className="h-36 w-36" />
              <p className="text-[9px] font-medium text-slate-800">Отсканируйте камерой телефона</p>
            </div>
          )}
          {props.peers.map((peer) => (
            <button key={peer.fullname} type="button" onClick={() => props.setPeerHost(peer.addresses[0] ?? props.peerHost)} className="rs-btn w-full text-left text-[10px]">
              {peer.fullname} ({peer.addresses.join(", ")})
            </button>
          ))}
          {props.syncResult && <p className="truncate font-mono text-[9px] text-rs-muted">{props.syncResult}</p>}
          <div className="flex gap-1 pt-1">
            <input type="password" value={props.backupPassword} onChange={(e) => props.setBackupPassword(e.target.value)} placeholder="Пароль .rshield" className="rs-input flex-1" />
            <button type="button" onClick={props.onExportBackup} className="rs-btn">Экспорт</button>
            <button type="button" onClick={props.onImportBackup} className="rs-btn">Импорт</button>
          </div>
          <div className="flex gap-1">
            <button
              type="button"
              disabled={!props.backupBlob.trim()}
              onClick={props.onDownloadRshieldFile}
              className="rs-btn flex-1 text-[9px]"
            >
              Сохранить .rshield
            </button>
            <label className="rs-btn flex-1 cursor-pointer text-center text-[9px]">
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
            <textarea value={props.backupBlob} onChange={(e) => props.setBackupBlob(e.target.value)} rows={2} placeholder="base64 .rshield" className="rs-input font-mono text-[9px]" />
          )}
        </section>

        <section className="rs-card space-y-1.5">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold text-rs-text">Логи ядра и карантин</h2>
            <div className="flex gap-1">
              <button type="button" onClick={props.onRefreshLogs} className="rs-btn py-0.5 text-[10px]">Логи</button>
              <button type="button" onClick={props.onClearQuarantine} className="rs-btn py-0.5 text-[10px]">Сброс ({props.quarantine.length})</button>
            </div>
          </div>
          {props.netProfiles.length > 0 && (
            <p className="text-[10px] text-rs-muted">
              Сетей в памяти: {props.netProfiles.length}{" "}
              <button type="button" onClick={props.onClearNetProfiles} className="underline">очистить</button>
            </p>
          )}
          {props.showLogs && (
            <div className="space-y-1">
              <pre className="max-h-40 overflow-auto rounded-lg bg-slate-950/70 p-2 font-mono text-[9px] text-slate-200">
                {props.coreLogs.length > 0 ? props.coreLogs.join("\n") : "Логов пока нет"}
              </pre>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard?.writeText(props.coreLogs.join("\n"));
                  props.onNotify("Логи скопированы");
                }}
                className="rs-btn w-full"
              >
                Копировать логи
              </button>
            </div>
          )}
        </section>
      </div>

      <TrafficStatsCard stats={props.trafficStats} onReset={props.onResetTrafficStats} />
    </div>
  );
}
