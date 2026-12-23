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

const initialStatus: TunnelStatus = {
  running: false,
  active_channel: "Не подключено",
  core_path: null,
  config_path: null,
  service_pipe: "\\\\.\\pipe\\RoadShieldCore",
  uptime_seconds: 0,
};

export default function App() {
  const [tab, setTab] = useState<"home" | "diag" | "sync">("home");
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
  const [secret, setSecret] = useState("warp-private-key-placeholder");
  const [protectedSecret, setProtectedSecret] = useState("");
  const [backupPassword, setBackupPassword] = useState("");
  const [backupPayload, setBackupPayload] = useState(
    JSON.stringify([{ key: "domains", value: ["claude.ai"], updated_at: Date.now() }], null, 2),
  );
  const [backupBlob, setBackupBlob] = useState("");
  const [peerHost, setPeerHost] = useState("192.168.43.1");
  const [syncResult, setSyncResult] = useState("");

  const refresh = useCallback(async () => {
    try {
      setStatus(await invoke<TunnelStatus>("get_status"));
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

  const protect = () =>
    run("DPAPI", async () => {
      const result = await invoke<string>("protect_secret", { value: secret });
      setProtectedSecret(result);
      setMessage("Секрет защищён DPAPI");
    });

  const unprotect = () =>
    run("DPAPI", async () => {
      setSecret(await invoke<string>("unprotect_secret", { protectedB64: protectedSecret }));
      setMessage("Секрет расшифрован DPAPI");
    });

  const hello = () =>
    run("Windows Hello", async () => {
      const ok = await invoke<boolean>("verify_windows_hello");
      setMessage(ok ? "Windows Hello подтверждён" : "Windows Hello недоступен или отменён");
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
      const result = await invoke<unknown>("sync_as_server", { localJson: backupPayload, timeoutSecs: 60 });
      setSyncResult(JSON.stringify(result, null, 2));
      setMessage("Синхронизация с телефоном завершена");
    });

  const syncAsClient = () =>
    run("Синхронизация с ПК", async () => {
      const result = await invoke<unknown>("sync_as_client", { host: peerHost, localJson: backupPayload });
      setSyncResult(JSON.stringify(result, null, 2));
      setMessage("Синхронизация с ПК завершена");
    });

  return (
    <div className="flex h-full w-full flex-col gap-2 p-3">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-white">RoadShield</h1>
          <p className="text-[11px] text-slate-400">Windows companion • v1.2.1</p>
        </div>
        <div className="flex gap-1">
          {(["home", "diag", "sync"] as const).map((key) => (
            <button
              key={key}
              type="button"
              onClick={() => setTab(key)}
              className={`rounded px-2 py-1 text-[11px] ${
                tab === key ? "bg-rs-accent text-slate-950" : "bg-slate-800 text-slate-300"
              }`}
            >
              {key === "home" ? "Главная" : key === "diag" ? "Диагностика" : "Синхр."}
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
            <h2 className="mb-2 text-sm font-semibold">DPAPI и Windows Hello</h2>
            <input
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="Секрет"
              className="mb-2 w-full rounded bg-slate-800 px-2 py-1 text-xs"
            />
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => void protect()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                DPAPI protect
              </button>
              <button type="button" onClick={() => void unprotect()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                DPAPI unprotect
              </button>
              <button type="button" onClick={() => void hello()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Windows Hello
              </button>
            </div>
            {protectedSecret && <p className="mt-2 break-all text-[10px] text-slate-500">DPAPI: {protectedSecret}</p>}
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
              placeholder="IP телефона"
              className="mb-2 w-full rounded bg-slate-800 px-2 py-1 text-xs"
            />
            <div className="mb-2 flex gap-2">
              <button type="button" onClick={() => void syncAsServer()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Ждать телефон (60 с)
              </button>
              <button type="button" onClick={() => void syncAsClient()} disabled={busy} className="rounded border border-slate-600 px-2 py-1">
                Синхронизировать с ПК
              </button>
            </div>
            {syncResult && (
              <textarea readOnly value={syncResult} rows={5} className="w-full rounded bg-slate-800 px-2 py-1 font-mono text-[10px]" />
            )}
            <p className="text-[10px] text-slate-500">
              Служба mDNS <code>_roadshield-sync._tcp.local.</code>, сопряжение Ed25519 + 6-значный PIN, транспорт TCP :45873 с
              шифрованием .rshield (PBKDF2 + AES-256-GCM).
            </p>
          </section>
        </div>
      )}
    </div>
  );
}
