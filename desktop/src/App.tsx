import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type TunnelStatus = {
  running: boolean;
  activeChannel: string;
  corePath: string | null;
  configPath: string | null;
  servicePipe: string;
};

type HealthItem = {
  service: string;
  status: string;
  latencyMs: number;
  detail: string;
};

const initialStatus: TunnelStatus = {
  running: false,
  activeChannel: "Не подключено",
  corePath: null,
  configPath: null,
  servicePipe: "\\\\.\\pipe\\RoadShieldCore",
};

export default function App() {
  const [status, setStatus] = useState<TunnelStatus>(initialStatus);
  const [message, setMessage] = useState<string>("");
  const [health, setHealth] = useState<HealthItem[]>([]);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const next = await invoke<TunnelStatus>("get_status");
      setStatus(next);
    } catch (err) {
      setMessage(`Нет связи с ядром Tauri: ${String(err)}`);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 3000);
    return () => clearInterval(timer);
  }, [refresh]);

  const toggleTunnel = async () => {
    setBusy(true);
    setMessage("");
    try {
      const text = await invoke<string>("toggle_tunnel");
      setMessage(text);
      await refresh();
    } catch (err) {
      setMessage(`Ошибка: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const fixConnection = async () => {
    setBusy(true);
    setMessage("");
    try {
      const text = await invoke<string>("fix_connection");
      setMessage(text);
    } catch (err) {
      setMessage(`Ошибка: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const runHealth = async () => {
    setBusy(true);
    try {
      const items = await invoke<HealthItem[]>("check_health");
      setHealth(items);
    } catch (err) {
      setMessage(`Светофор: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex h-full w-full flex-col gap-3 p-4">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-white">RoadShield</h1>
          <p className="text-xs text-slate-400">Windows companion • v1.2.1</p>
        </div>
        <span
          className={`rounded-full px-2 py-1 text-[11px] ${
            status.running ? "bg-rs-green/20 text-rs-green" : "bg-slate-700 text-slate-300"
          }`}
        >
          {status.running ? "Подключено" : "Отключено"}
        </span>
      </header>

      <section className="rounded-xl bg-rs-surface p-4">
        <button
          type="button"
          onClick={() => void toggleTunnel()}
          disabled={busy}
          className="w-full rounded-lg bg-rs-accent px-4 py-3 text-base font-semibold text-slate-950 disabled:opacity-60"
        >
          {status.running ? "Отключить" : "Подключить"}
        </button>
        <p className="mt-3 text-sm text-slate-300">Канал: {status.activeChannel}</p>
        <p className="mt-1 break-all text-[11px] text-slate-500">
          Sidecar: {status.corePath ?? "sing-box.exe не найден (desktop/src-tauri/binaries/)"}
        </p>
        <div className="mt-3 flex gap-2">
          <button
            type="button"
            onClick={() => void fixConnection()}
            disabled={busy}
            className="flex-1 rounded-md border border-slate-600 px-3 py-2 text-sm disabled:opacity-60"
          >
            Починить связь
          </button>
          <button
            type="button"
            onClick={() => void runHealth()}
            disabled={busy}
            className="flex-1 rounded-md border border-slate-600 px-3 py-2 text-sm disabled:opacity-60"
          >
            Светофор
          </button>
        </div>
        {message && <p className="mt-2 text-xs text-amber-300">{message}</p>}
      </section>

      <section className="rounded-xl bg-rs-surface p-4">
        <h2 className="text-sm font-semibold">Светофор сервисов</h2>
        {health.length === 0 ? (
          <p className="mt-2 text-xs text-slate-400">
            Нажмите «Светофор»: проверки идут через локальный mixed-прокси 127.0.0.1:10808.
          </p>
        ) : (
          <ul className="mt-2 space-y-2">
            {health.map((item) => (
              <li key={item.service} className="flex items-center justify-between text-xs">
                <span className="text-slate-200">{item.service}</span>
                <span
                  className={
                    item.status === "GREEN"
                      ? "text-rs-green"
                      : item.status === "YELLOW"
                        ? "text-rs-yellow"
                        : "text-rs-red"
                  }
                >
                  {item.status} • {item.latencyMs} мс
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded-xl bg-rs-surface p-4 text-xs text-slate-400">
        <h2 className="text-sm font-semibold text-slate-200">TUN и Split Tunneling</h2>
        <p className="mt-2">
          Умный режим: домены Telegram / Gemini / Antigravity / ChatGPT / Claude + процессы Telegram.exe,
          Antigravity.exe; исключения: локальные сети, .ru/.рф/.su/.by, выбранные .exe.
        </p>
        <p className="mt-2 break-all">Служба IPC: {status.servicePipe}</p>
      </section>
    </div>
  );
}
