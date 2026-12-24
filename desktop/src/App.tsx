import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type TunnelStatus = {
  running: boolean;
  active_channel: string;
  core_path: string | null;
  config_path: string | null;
  service_pipe: string;
  uptime_seconds: number;
};

type HealthItem = { service: string; status: string; latency_ms: number; detail: string };
type ClaudeSafety = { safe: boolean; indicator: string; warning: string | null };
type AuditResult = {
  direct_ip: string | null;
  exit_ip: { ip: string; country: string | null; org: string | null } | null;
  dns_resolver: string | null;
  error: string | null;
};
type Sniffed = { host: string; route: "Direct" | "Proxy" | "Blocked"; last_seen_ms: number };
type ScanResult = {
  endpoints: { host: string; port: number; rtt_ms: number }[];
  probed: number;
  skipped_quarantined: number;
  duration_ms: number;
};
type Preset = { jc: number; jmin: number; jmax: number; s1: number; s2: number; h1: number; h2: number; h3: number; h4: number };
type SrsResult = { updated_tags: string[]; failed_tags: string[]; last_updated_epoch_ms: number };
type ProfileForm = {
  clash_secret: string;
  warp_private_key: string;
  warp_ipv6: string;
  warp_server: string;
  warp_port: number;
  reserved: [number, number, number];
  jc: number;
  jmin: number;
  jmax: number;
  worker_server: string;
  worker_uuid: string;
  worker_domain: string;
  proxy_ip: string;
  smart_dns_host: string;
  hotspot_user: string;
  hotspot_password: string;
  youtube_channel: string;
  process_proxy: string;
  process_direct: string;
  full_tunnel_mode: boolean;
  data_saver_enabled: boolean;
  ai_guard_openai: boolean;
  ai_guard_gemini: boolean;
  custom_proxy_domains: string;
  custom_direct_domains: string;
};

const initialStatus: TunnelStatus = {
  running: false,
  active_channel: "Не подключено",
  core_path: null,
  config_path: null,
  service_pipe: "\\\\.\\pipe\\RoadShieldCore",
  uptime_seconds: 0,
};

export default function App() {
  const [tab, setTab] = useState<"home" | "diag" | "sync" | "profile">("home");
  const [profile, setProfile] = useState<ProfileForm>({
    clash_secret: "",
    warp_private_key: "",
    warp_ipv6: "2606:4700:110:8a36:df92:102a:9602:fa18",
    warp_server: "162.159.192.1",
    warp_port: 2408,
    reserved: [0, 0, 0],
    jc: 4,
    jmin: 40,
    jmax: 80,
    worker_server: "",
    worker_uuid: "",
    worker_domain: "",
    proxy_ip: "",
    smart_dns_host: "dns.google",
    hotspot_user: "rsuser",
    hotspot_password: "",
    youtube_channel: "warp-amnezia-out",
    process_proxy: "antigravity.exe",
    process_direct: "",
    full_tunnel_mode: false,
    data_saver_enabled: true,
    ai_guard_openai: true,
    ai_guard_gemini: true,
    custom_proxy_domains: "",
    custom_direct_domains: "",
  });
  const [profileSaved, setProfileSaved] = useState(false);
  const [status, setStatus] = useState<TunnelStatus>(initialStatus);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [health, setHealth] = useState<HealthItem[]>([]);
  const [claude, setClaude] = useState<ClaudeSafety | null>(null);
  const [audit, setAudit] = useState<AuditResult | null>(null);
  const [sniffer, setSniffer] = useState<Sniffed[]>([]);
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [preset, setPreset] = useState<Preset | null>(null);
  const [srs, setSrs] = useState<SrsResult | null>(null);
  const [backupPassword, setBackupPassword] = useState("");
  const [backupPayload, setBackupPayload] = useState(
    JSON.stringify([{ key: "domains", value: ["claude.ai"], updated_at: Date.now() }], null, 2),
  );
  const [backupBlob, setBackupBlob] = useState("");
  const [peerHost, setPeerHost] = useState("192.168.43.1");
  const [syncPin, setSyncPin] = useState("");
  const [showPin, setShowPin] = useState(false);
  const [helloLock, setHelloLock] = useState(false);
  const [syncResult, setSyncResult] = useState("");
  const [peers, setPeers] = useState<{ fullname: string; addresses: string[]; port: number; version: string | null }[]>([]);

  const refresh = useCallback(async () => {
    try {
      setStatus(await invoke<TunnelStatus>("get_status"));
      setProfileSaved(await invoke<boolean>("profile_configured"));
      setHelloLock(await invoke<boolean>("hello_lock_state"));
    } catch (err) {
      setMessage(`Нет связи с ядром Tauri: ${String(err)}`);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 3000);
    return () => clearInterval(timer);
  }, [refresh]);

  const run = async (label: string, action: () => Promise<void>) => {
    setBusy(true);
    setMessage("");
    try {
      await action();
    } catch (err) {
      setMessage(`${label}: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const toggleTunnel = () =>
    run("Туннель", async () => {
      setMessage(await invoke<string>("toggle_tunnel"));
      await refresh();
    });

  const fixConnection = () =>
    run("Починить связь", async () => {
      setMessage(await invoke<string>("fix_connection"));
      await refresh();
    });

  const runHealth = () =>
    run("Светофор", async () => {
      setHealth(await invoke<HealthItem[]>("check_health"));
    });

  const runClaudeSafety = () =>
    run("Claude Safety", async () => {
      setClaude(await invoke<ClaudeSafety>("check_claude_safety"));
    });

  const runAudit = () =>
    run("IP & DNS Audit", async () => {
      setAudit(await invoke<AuditResult>("run_ip_dns_audit"));
    });

  const runSniffer = () =>
    run("Сниффер", async () => {
      setSniffer(await invoke<Sniffed[]>("fetch_sniffer", { clashSecret: "" }));
    });

  const runScan = () =>
    run("Сканер WARP", async () => {
      setScan(await invoke<ScanResult>("scan_warp_endpoints", { quarantined: [] }));
    });

  const runPreset = () =>
    run("Пресет AmneziaWG", async () => {
      setPreset(await invoke<Preset>("regenerate_amnezia_preset"));
    });

  const runSrs = () =>
    run("Обновление .srs", async () => {
      setSrs(await invoke<SrsResult>("update_srs", { targetDir: "rules" }));
    });

  const hello = () =>
    run("Windows Hello", async () => {
      const ok = await invoke<boolean>("verify_windows_hello");
      setMessage(ok ? "Windows Hello подтверждён" : "Windows Hello недоступен или отменён");
    });

  const enableHelloLock = () =>
    run("Windows Hello", async () => {
      setMessage(await invoke<string>("enable_hello_lock"));
      setHelloLock(true);
    });

  const disableHelloLock = () =>
    run("Windows Hello", async () => {
      setMessage(await invoke<string>("disable_hello_lock"));
      setHelloLock(false);
    });

  const generateSyncPin = () =>
    run("PIN", async () => {
      setSyncPin(await invoke<string>("generate_sync_pin"));
    });

  const createBackup = () =>
    run("Создание .rshield", async () => {
      setBackupBlob(await invoke<string>("create_rshield_backup", { payloadJson: backupPayload, password: backupPassword }));
      setMessage("Контейнер .rshield создан (base64)");
    });

  const openBackup = () =>
    run("Открытие .rshield", async () => {
      setBackupPayload(await invoke<string>("open_rshield_backup", { containerB64: backupBlob, password: backupPassword }));
      setMessage("Контейнер .rshield расшифрован");
    });

  const syncAsServer = () =>
    run("Синхронизация (ожидание)", async () => {
      if (!/^\d{6}$/.test(syncPin)) {
        setMessage("Введите или сгенерируйте 6-значный PIN");
        return;
      }
      try {
        const result = await invoke<unknown>("sync_as_server", { timeoutSecs: 60, pin: syncPin });
        setSyncResult(JSON.stringify(result, null, 2));
        setMessage("Синхронизация с телефоном завершена");
      } finally {
        // One-time PIN: never reuse it after a server session, even on error/timeout.
        try {
          setSyncPin(await invoke<string>("generate_sync_pin"));
        } catch {
          setSyncPin("");
        }
      }
    });

  const syncAsClient = () =>
    run("Синхронизация с ПК", async () => {
      if (!/^\d{6}$/.test(syncPin)) {
        setMessage("Введите 6-значный PIN, показанный на втором устройстве");
        return;
      }
      try {
        const result = await invoke<unknown>("sync_as_client", { host: peerHost, pin: syncPin });
        setSyncResult(JSON.stringify(result, null, 2));
        setMessage("Синхронизация с ПК завершена");
      } finally {
        setSyncPin("");
      }
    });

  const forgetSyncPeer = () => {
    const confirmed = window.confirm(
      "Забыть доверенное устройство? После этого нужно также сбросить доверие на телефоне или пересопрячь заново.",
    );
    if (!confirmed) {
      return;
    }
    void run("Забыть устройство", async () => {
      setMessage(await invoke<string>("forget_sync_peer"));
      setSyncResult("");
      setSyncPin("");
      setShowPin(false);
    });
  };

  const discoverPeers = () =>
    run("Поиск устройств (mDNS)", async () => {
      const found = await invoke<{ fullname: string; addresses: string[]; port: number; version: string | null }[]>(
        "discover_sync_peers",
        { timeoutMs: 5000 },
      );
      setPeers(found);
      setMessage(found.length > 0 ? `Найдено устройств: ${found.length}` : "Устройства RoadShield в сети не найдены");
    });

  const enableProxy = (mode: "Pac" | "Full" | "EnvOnly") =>
    run("Системный прокси", async () => {
      setMessage(await invoke<string>("set_system_proxy", { mode }));
    });

  const disableProxy = () =>
    run("Отключение прокси", async () => {
      setMessage(await invoke<string>("clear_system_proxy"));
    });

  const setField = <K extends keyof ProfileForm>(key: K, value: ProfileForm[K]) => {
    setProfile((prev) => ({ ...prev, [key]: value }));
  };

  const payloadToSend = () => ({
    ...profile,
    process_proxy: profile.process_proxy.split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
    process_direct: profile.process_direct.split(/[,\n]/).map((s) => s.trim()).filter(Boolean),
    custom_proxy_domains: profile.custom_proxy_domains.split(/[,\n]/).map((s) => s.trim().toLowerCase()).filter(Boolean),
    custom_direct_domains: profile.custom_direct_domains.split(/[,\n]/).map((s) => s.trim().toLowerCase()).filter(Boolean),
  });

  const saveProfile = () =>
    run("Сохранение профиля", async () => {
      const result = await invoke<string>("save_profile", { profileJson: JSON.stringify(payloadToSend()) });
      setProfileSaved(true);
      setMessage(result);
    });

  const loadProfile = () =>
    run("Загрузка профиля", async () => {
      const raw = await invoke<string>("load_profile");
      const parsed = JSON.parse(raw) as Partial<ProfileForm>;
      setProfile((prev) => ({
        ...prev,
        ...parsed,
        reserved: parsed.reserved ?? prev.reserved,
        process_proxy: parsed.process_proxy ?? prev.process_proxy,
        process_direct: parsed.process_direct ?? prev.process_direct,
        custom_proxy_domains: parsed.custom_proxy_domains ?? prev.custom_proxy_domains,
        custom_direct_domains: parsed.custom_direct_domains ?? prev.custom_direct_domains,
      }));
      setMessage("Профиль загружен (DPAPI)");
    });

  return (
    <div className="flex h-full w-full flex-col gap-2 p-3">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-white">RoadShield</h1>
          <p className="text-[11px] text-slate-400">Windows companion • v1.2.2</p>
        </div>
        <div className="flex gap-1">
          {(["home", "diag", "sync", "profile"] as const).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded px-2 py-1 text-[11px] ${
                tab === key ? "bg-rs-accent text-slate-950" : "bg-slate-800 text-slate-300"
              }`}
            >
              {key === "home" ? "Главная" : key === "diag" ? "Диагностика" : key === "sync" ? "Синхр." : "Профиль"}
            </button>
          ))}
        </div>
      </header>

      {message && (
        <div className="rounded-md bg-amber-900/40 px-2 py-1 text-[11px] text-amber-200">{message}</div>
      )}

      {tab === "home" && (
        <div className="flex flex-1 flex-col gap-3 overflow-y-auto">
          <section className="rounded-xl bg-rs-surface p-4">
            <div className="mb-2 flex items-center justify-between text-xs">
              <span className={status.running ? "text-rs-green" : "text-slate-400"}>
                {status.running ? "Подключено" : "Отключено"}
              </span>
              <span className="text-slate-500">{status.uptime_seconds}s</span>
            </div>
            <button
              type="button"
              onClick={() => void toggleTunnel()}
              disabled={busy}
              className="w-full rounded-lg bg-rs-accent px-4 py-3 text-base font-semibold text-slate-950 disabled:opacity-60"
            >
              {status.running ? "Отключить" : "Подключить"}
            </button>
            <p className="mt-3 text-sm text-slate-300">Канал: {status.active_channel}</p>
            <p className="mt-1 break-all text-[10px] text-slate-500">
              Sidecar: {status.core_path ?? "sing-box.exe не найден (scripts/fetch-desktop-binaries.ps1)"}
            </p>
            <div className="mt-3 flex gap-2">
              <button type="button" onClick={() => void fixConnection()} disabled={busy} className="flex-1 rounded-md border border-slate-600 px-2 py-2 text-xs disabled:opacity-60">
                Починить связь
              </button>
              <button type="button" onClick={() => void runHealth()} disabled={busy} className="flex-1 rounded-md border border-slate-600 px-2 py-2 text-xs disabled:opacity-60">
                Светофор
              </button>
            </div>
            {health.length > 0 && (
              <ul className="mt-3 space-y-1">
                {health.map((item) => (
                  <li key={item.service} className="flex justify-between text-[11px]">
                    <span>{item.service}</span>
                    <span
                      className={
                        item.status === "GREEN" ? "text-rs-green" : item.status === "YELLOW" ? "text-rs-yellow" : "text-rs-red"
                      }
                    >
                      {item.status} • {item.latency_ms} мс
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="rounded-xl bg-rs-surface p-4 text-[11px] text-slate-400">
            <h2 className="text-sm font-semibold text-slate-200">TUN и Split Tunneling</h2>
            <p className="mt-2">
              Умный режим: домены Telegram / Gemini / Antigravity / ChatGPT / Claude + процессы Telegram.exe,
              Antigravity.exe; исключения: локальные сети, .ru/.рф/.su/.by, выбранные .exe.
            </p>
            <p className="mt-2 break-all">Служба IPC: {status.service_pipe}</p>
          </section>
        </div>
      )}

      {tab === "diag" && (
        <div className="flex flex-1 flex-col gap-2 overflow-y-auto text-xs">
          <div className="grid grid-cols-2 gap-2">
            <button type="button" onClick={() => void runClaudeSafety()} disabled={busy} className="rounded-md border border-slate-600 px-2 py-2 disabled:opacity-60">
              Claude Safety
            </button>
            <button type="button" onClick={() => void runAudit()} disabled={busy} className="rounded-md border border-slate-600 px-2 py-2 disabled:opacity-60">
              IP &amp; DNS Audit
            </button>
            <button type="button" onClick={() => void runSniffer()} disabled={busy} className="rounded-md border border-slate-600 px-2 py-2 disabled:opacity-60">
              Что не открылось?
            </button>
            <button type="button" onClick={() => void runScan()} disabled={busy} className="rounded-md border border-slate-600 px-2 py-2 disabled:opacity-60">
              Сканер WARP
            </button>
            <button type="button" onClick={() => void runPreset()} disabled={busy} className="rounded-md border border-slate-600 px-2 py-2 disabled:opacity-60">
              Пресет AmneziaWG
            </button>
            <button type="button" onClick={() => void runSrs()} disabled={busy} className="rounded-md border border-slate-600 px-2 py-2 disabled:opacity-60">
              Обновить .srs
            </button>
          </div>
          {claude && (
            <div className="rounded-md bg-rs-surface p-2">
              <p className={claude.safe ? "text-rs-green" : "text-rs-red"}>
                Claude: {claude.indicator} {claude.warning ? `— ${claude.warning}` : "— риск не обнаружен"}
              </p>
            </div>
          )}
          {audit && (
            <div className="rounded-md bg-rs-surface p-2">
              <p>Реальный IP: {audit.direct_ip ?? "—"}</p>
              <p>
                Выход: {audit.exit_ip ? `${audit.exit_ip.ip} (${audit.exit_ip.country ?? "?"}, ${audit.exit_ip.org ?? "?"})` : "—"}
              </p>
              <p>DNS: {audit.dns_resolver ?? "—"}</p>
              {audit.error && <p className="text-rs-yellow">{audit.error}</p>}
            </div>
          )}
          {preset && (
            <div className="rounded-md bg-rs-surface p-2">
              Пресет: jc={preset.jc}, jmin={preset.jmin}, jmax={preset.jmax}, h1..h4={preset.h1},{preset.h2},{preset.h3},{preset.h4}
            </div>
          )}
          {scan && (
            <div className="rounded-md bg-rs-surface p-2">
              <p>Сканирование: {scan.probed} проверено, {scan.skipped_quarantined} в карантине, {scan.duration_ms} мс</p>
              {scan.endpoints.map((ep) => (
                <p key={`${ep.host}:${ep.port}`} className="text-[11px] text-slate-300">
                  {ep.host}:{ep.port} — {ep.rtt_ms} мс
                </p>
              ))}
            </div>
          )}
          {srs && (
            <div className="rounded-md bg-rs-surface p-2">
              <p>Обновлено: {srs.updated_tags.join(", ") || "—"}</p>
              <p>Не удалось: {srs.failed_tags.join(", ") || "—"}</p>
            </div>
          )}
          {sniffer.length > 0 && (
            <div className="rounded-md bg-rs-surface p-2">
              {sniffer.map((item) => (
                <p key={item.host} className="flex justify-between text-[11px]">
                  <span>{item.host}</span>
                  <span className="text-slate-400">{item.route}</span>
                </p>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "sync" && (
        <div className="flex flex-1 flex-col gap-2 overflow-y-auto text-xs">
          <section className="rounded-xl bg-rs-surface p-3">
            <h2 className="mb-2 text-sm font-semibold">Windows Hello</h2>
            <p className="mb-2 text-[10px] text-slate-500">
              При включённой защите доступ к ключам, профилю и .rshield требует подтверждения Windows Hello.
            </p>
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => void hello()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Проверить Windows Hello
              </button>
              {helloLock ? (
                <button type="button" onClick={() => void disableHelloLock()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                  Отключить защиту
                </button>
              ) : (
                <button type="button" onClick={() => void enableHelloLock()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                  Включить защиту
                </button>
              )}
            </div>
          </section>
          <section className="rounded-xl bg-rs-surface p-3">
            <h2 className="mb-2 text-sm font-semibold">.rshield (PBKDF2 + AES-256-GCM)</h2>
            <input
              type="password"
              value={backupPassword}
              onChange={(e) => setBackupPassword(e.target.value)}
              placeholder="Пароль бэкапа"
              className="mb-2 w-full rounded bg-slate-800 px-2 py-1 text-xs"
            />
            <textarea
              value={backupPayload}
              onChange={(e) => setBackupPayload(e.target.value)}
              rows={4}
              className="mb-2 w-full rounded bg-slate-800 px-2 py-1 font-mono text-[10px]"
            />
            <div className="mb-2 flex gap-2">
              <button type="button" onClick={() => void createBackup()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Зашифровать
              </button>
              <button type="button" onClick={() => void openBackup()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Расшифровать
              </button>
            </div>
            <textarea
              value={backupBlob}
              onChange={(e) => setBackupBlob(e.target.value)}
              rows={3}
              placeholder="base64 контейнера .rshield"
              className="w-full rounded bg-slate-800 px-2 py-1 font-mono text-[10px]"
            />
          </section>
          <section className="rounded-xl bg-rs-surface p-3">
            <h2 className="mb-2 text-sm font-semibold">Локальная синхронизация</h2>
            <input
              value={peerHost}
              onChange={(e) => setPeerHost(e.target.value)}
              placeholder="IP второго устройства"
              className="mb-2 w-full rounded bg-slate-800 px-2 py-1 text-xs"
            />
            <div className="mb-2 flex flex-wrap gap-2">
              <input
                type={showPin ? "text" : "password"}
                value={syncPin}
                onChange={(e) => setSyncPin(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="PIN из 6 цифр"
                inputMode="numeric"
                autoComplete="off"
                spellCheck={false}
                className="min-w-0 flex-1 rounded bg-slate-800 px-2 py-1 font-mono text-xs"
              />
              <button
                type="button"
                onClick={() => setShowPin((value) => !value)}
                disabled={busy}
                aria-label={showPin ? "Скрыть PIN" : "Показать PIN"}
                className="rounded border border-slate-600 px-2 py-1 text-[10px]"
              >
                {showPin ? "Скрыть PIN" : "Показать PIN"}
              </button>
              <button
                type="button"
                onClick={() => void generateSyncPin()}
                disabled={busy}
                className="rounded border border-slate-600 px-2 py-1 text-[10px]"
              >
                Сгенерировать PIN
              </button>
            </div>
            <div className="mb-2 flex flex-wrap gap-2">
              <button type="button" onClick={() => void discoverPeers()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Найти устройства (mDNS)
              </button>
              <button type="button" onClick={() => void syncAsServer()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Ждать телефон (60 с)
              </button>
              <button type="button" onClick={() => void syncAsClient()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Синхронизировать с ПК
              </button>
            </div>
            {peers.length > 0 && (
              <div className="mb-2 space-y-1">
                {peers.map((peer) => (
                  <button
                    key={peer.fullname}
                    type="button"
                    onClick={() => setPeerHost(peer.addresses[0] ?? peerHost)}
                    className="block w-full rounded border border-slate-700 px-2 py-1 text-left text-[10px]"
                  >
                    {peer.fullname} — {peer.addresses.join(", ")}:{peer.port} {peer.version ? `v${peer.version}` : ""}
                  </button>
                ))}
              </div>
            )}
            {syncResult && (
              <textarea readOnly value={syncResult} rows={5} className="w-full rounded bg-slate-800 px-2 py-1 font-mono text-[10px]" />
            )}
            <div className="my-2 rounded border border-amber-700/50 bg-amber-950/20 p-2">
              <button
                type="button"
                onClick={() => forgetSyncPeer()}
                disabled={busy}
                className="mb-1 rounded border border-slate-600 px-2 py-1 text-[10px] disabled:opacity-60"
              >
                Забыть доверенное устройство
              </button>
              <p className="text-[10px] text-slate-500">
                Удаляет закреплённый сертификат и Ed25519-ключ пира и пересоздаёт локальные ключи
                синхронизации. После забытия сбросьте доверие и на телефоне или пересопрягите заново.
              </p>
            </div>
            <p className="text-[10px] text-slate-500">
              Служба mDNS <code>_roadshield-sync._tcp.local.</code> рекламируется только во время ожидания телефона;
              TLS 1.3 mTLS: после первого сопряжения SHA-256 сертификата и Ed25519-ключ пира закрепляются
              (TOFU-пиннинг) в DPAPI-состоянии, при несовпадении синхронизация отклоняется до передачи записей.
              Разовый 6-значный PIN (PBKDF2 600k, HMAC-подтверждение обеих сторон) генерируется новый после каждой
              попытки и не возвращается в результате; шифрованный .rshield (AES-256-GCM) по TCP :45873.
              Синхронизируются сохранённый DPAPI-профиль (WARP, Worker, домены, Smart DNS, маршрутизация) и записи
              Android; перед обменом сохраните профиль.
            </p>
          </section>
        </div>
      )}

      {tab === "profile" && (
        <div className="flex flex-1 flex-col gap-2 overflow-y-auto text-[11px]">
          <div className="flex gap-2">
            <button type="button" onClick={() => void saveProfile()} disabled={busy} className="flex-1 rounded bg-rs-accent px-2 py-1 font-semibold text-slate-950 disabled:opacity-60">
              Сохранить профиль (DPAPI)
            </button>
            <button type="button" onClick={() => void loadProfile()} disabled={busy} className="flex-1 rounded border border-slate-600 px-2 py-1">
              Загрузить
            </button>
          </div>
          <p className={profileSaved ? "text-rs-green" : "text-amber-300"}>
            {profileSaved ? "Профиль сохранён — можно подключаться" : "Профиль не сохранён (нужны реальные ключи WARP/Worker)"}
          </p>
          <section className="rounded-xl bg-rs-surface p-2">
            <h2 className="mb-1 text-xs font-semibold">Системный прокси Windows (без администратора)</h2>
            <p className="mb-1 text-[10px] text-slate-500">
              Fallback: локальный PAC http://127.0.0.1:10809/proxy.pac и mixed-прокси 127.0.0.1:10808.
            </p>
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => void enableProxy("Pac")} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                PAC (рекомендуется)
              </button>
              <button type="button" onClick={() => void enableProxy("Full")} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Полный прокси
              </button>
              <button type="button" onClick={() => void enableProxy("EnvOnly")} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Только env
              </button>
              <button type="button" onClick={() => void disableProxy()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Отключить прокси
              </button>
            </div>
          </section>
          <section className="rounded-xl bg-rs-surface p-2">
            <h2 className="mb-1 text-xs font-semibold">WARP + AmneziaWG</h2>
            <input value={profile.warp_private_key} onChange={(e) => setField("warp_private_key", e.target.value)} placeholder="WARP private key (X25519 base64)" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 font-mono text-[10px]" />
            <input value={profile.warp_ipv6} onChange={(e) => setField("warp_ipv6", e.target.value)} placeholder="WARP IPv6" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 font-mono text-[10px]" />
            <div className="mb-1 flex gap-1">
              <input value={profile.warp_server} onChange={(e) => setField("warp_server", e.target.value)} placeholder="Endpoint host" className="flex-1 rounded bg-slate-800 px-2 py-1 text-[10px]" />
              <input type="number" value={profile.warp_port} onChange={(e) => setField("warp_port", Number(e.target.value))} placeholder="Port" className="w-20 rounded bg-slate-800 px-2 py-1 text-[10px]" />
            </div>
            <div className="flex gap-1">
              <input type="number" value={profile.jc} onChange={(e) => setField("jc", Number(e.target.value))} className="w-1/3 rounded bg-slate-800 px-1 py-1 text-[10px]" title="jc" />
              <input type="number" value={profile.jmin} onChange={(e) => setField("jmin", Number(e.target.value))} className="w-1/3 rounded bg-slate-800 px-1 py-1 text-[10px]" title="jmin" />
              <input type="number" value={profile.jmax} onChange={(e) => setField("jmax", Number(e.target.value))} className="w-1/3 rounded bg-slate-800 px-1 py-1 text-[10px]" title="jmax" />
            </div>
            <div className="mt-1 flex gap-1">
              {([0, 1, 2] as const).map((idx) => (
                <input key={idx} type="number" min={0} max={255} value={profile.reserved[idx]} onChange={(e) => {
                  const next: [number, number, number] = [...profile.reserved] as [number, number, number];
                  next[idx] = Number(e.target.value);
                  setField("reserved", next);
                }} placeholder={`reserved[${idx}]`} className="w-1/3 rounded bg-slate-800 px-1 py-1 text-[10px]" />
              ))}
            </div>
          </section>
          <section className="rounded-xl bg-rs-surface p-2">
            <h2 className="mb-1 text-xs font-semibold">Cloudflare Worker</h2>
            <input value={profile.worker_server} onChange={(e) => setField("worker_server", e.target.value)} placeholder="Host / Domain" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 text-[10px]" />
            <input value={profile.worker_domain} onChange={(e) => setField("worker_domain", e.target.value)} placeholder="Worker domain (SNI/Host)" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 text-[10px]" />
            <input value={profile.worker_uuid} onChange={(e) => setField("worker_uuid", e.target.value)} placeholder="Worker UUID" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 font-mono text-[10px]" />
            <input value={profile.proxy_ip} onChange={(e) => setField("proxy_ip", e.target.value)} placeholder="ProxyIP host:port" className="w-full rounded bg-slate-800 px-2 py-1 text-[10px]" />
          </section>
          <section className="rounded-xl bg-rs-surface p-2">
            <h2 className="mb-1 text-xs font-semibold">Smart DNS и раздача</h2>
            <input value={profile.smart_dns_host} onChange={(e) => setField("smart_dns_host", e.target.value)} placeholder="Smart DNS DoH host" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 text-[10px]" />
            <input value={profile.clash_secret} onChange={(e) => setField("clash_secret", e.target.value)} placeholder="Clash API secret" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 font-mono text-[10px]" />
            <div className="mb-1 flex gap-1">
              <input value={profile.hotspot_user} onChange={(e) => setField("hotspot_user", e.target.value)} placeholder="Hotspot user" className="w-1/2 rounded bg-slate-800 px-2 py-1 text-[10px]" />
              <input value={profile.hotspot_password} onChange={(e) => setField("hotspot_password", e.target.value)} placeholder="Hotspot password" className="w-1/2 rounded bg-slate-800 px-2 py-1 text-[10px]" />
            </div>
            <input value={profile.custom_proxy_domains} onChange={(e) => setField("custom_proxy_domains", e.target.value)} placeholder="Доп. домены в туннель (через запятую)" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 text-[10px]" />
            <input value={profile.custom_direct_domains} onChange={(e) => setField("custom_direct_domains", e.target.value)} placeholder="Доп. домены напрямую (через запятую)" className="w-full rounded bg-slate-800 px-2 py-1 text-[10px]" />
          </section>
          <section className="rounded-xl bg-rs-surface p-2">
            <h2 className="mb-1 text-xs font-semibold">Маршрутизация и процессы</h2>
            <label className="mb-1 flex items-center gap-2"><input type="checkbox" checked={profile.full_tunnel_mode} onChange={(e) => setField("full_tunnel_mode", e.target.checked)} /> Весь трафик (Full tunnel)</label>
            <label className="mb-1 flex items-center gap-2"><input type="checkbox" checked={profile.data_saver_enabled} onChange={(e) => setField("data_saver_enabled", e.target.checked)} /> Data Saver (блокировка рекламы)</label>
            <label className="mb-1 flex items-center gap-2"><input type="checkbox" checked={profile.ai_guard_openai} onChange={(e) => setField("ai_guard_openai", e.target.checked)} /> AI Guard: OpenAI/ChatGPT</label>
            <label className="mb-1 flex items-center gap-2"><input type="checkbox" checked={profile.ai_guard_gemini} onChange={(e) => setField("ai_guard_gemini", e.target.checked)} /> AI Guard: Google AI/Gemini</label>
            <select value={profile.youtube_channel} onChange={(e) => setField("youtube_channel", e.target.value)} className="mb-1 w-full rounded bg-slate-800 px-2 py-1 text-[10px]">
              <option value="warp-amnezia-out">YouTube → WARP + AmneziaWG</option>
              <option value="direct-out">YouTube → напрямую</option>
            </select>
            <input value={profile.process_proxy} onChange={(e) => setField("process_proxy", e.target.value)} placeholder="Процессы в туннель (exe через запятую)" className="mb-1 w-full rounded bg-slate-800 px-2 py-1 text-[10px]" />
            <input value={profile.process_direct} onChange={(e) => setField("process_direct", e.target.value)} placeholder="Процессы напрямую (exe через запятую)" className="w-full rounded bg-slate-800 px-2 py-1 text-[10px]" />
          </section>
        </div>
      )}
    </div>
  );
}
