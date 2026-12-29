import { useState } from "react";

export function PrivateRelayWizardModal({
  onImportUri,
  onNotify,
  onClose,
}: {
  onImportUri: (uri: string) => void;
  onNotify: (msg: string) => void;
  onClose: () => void;
}) {
  const [mode, setMode] = useState<"deno" | "vps" | "ssh">("deno");
  const [uuid, setUuid] = useState(() => crypto.randomUUID());
  const [host, setHost] = useState("");
  const [user, setUser] = useState("root");
  const [pass, setPass] = useState("");
  const [port, setPort] = useState("22");

  const denoUri = host.trim()
    ? `vless://${uuid}@${host.trim()}:443?encryption=none&security=tls&sni=${host.trim()}&type=ws&host=${host.trim()}&path=/&fp=chrome#Deno-Relay`
    : `vless://${uuid}@<PROJECT>.deno.dev:443?encryption=none&security=tls&sni=<PROJECT>.deno.dev&type=ws&host=<PROJECT>.deno.dev&path=/&fp=chrome#Deno-Relay`;

  const vpsCmd = "sudo bash vps-reality-setup.sh www.microsoft.com 443 RoadShield-VPS";
  const sshUri = `ssh://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${host.trim() || "<SERVER_IP>"}:${port}#My-SSH-Tunnel`;

  const copy = (text: string, label: string) => {
    void navigator.clipboard?.writeText(text);
    onNotify(`${label} скопирован`);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm">
      <div className="rs-card w-full max-w-md space-y-3 border-rs-accent/50 p-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold text-rs-text">Мастер личного релея (без Cloudflare)</h2>
          <button type="button" onClick={onClose} className="text-xs text-rs-muted hover:text-rs-text">✕</button>
        </div>

        <div className="flex gap-1">
          {([
            ["deno", "Deno Deploy"],
            ["vps", "VPS Reality"],
            ["ssh", "SSH-туннель"],
          ] as const).map(([id, lbl]) => (
            <button
              key={id}
              type="button"
              onClick={() => setMode(id)}
              className={`flex-1 rounded-lg px-2 py-1 text-[10px] font-medium transition ${
                mode === id ? "bg-rs-accent text-slate-950" : "border border-rs-border bg-rs-elevated text-rs-muted"
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>

        {mode === "deno" && (
          <div className="space-y-2 text-[10px]">
            <p className="text-rs-muted">
              1. Создайте проект на <span className="font-mono text-rs-text">dash.deno.com</span> и вставьте{" "}
              <span className="font-mono text-rs-text">scripts/deploy-independent-relay/deno-vless.ts</span>.
            </p>
            <div className="flex gap-1">
              <input value={uuid} readOnly className="rs-input flex-1 font-mono text-[9px]" />
              <button type="button" onClick={() => setUuid(crypto.randomUUID())} className="rs-btn">Новый</button>
              <button type="button" onClick={() => copy(uuid, "UUID")} className="rs-btn">Коп.</button>
            </div>
            <input
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="Домен проекта (например my-relay.deno.dev)"
              className="rs-input text-[10px]"
            />
            <pre className="overflow-x-auto rounded-lg bg-slate-950/70 p-2 font-mono text-[9px] text-slate-200">{denoUri}</pre>
            <div className="flex gap-1.5">
              <button type="button" onClick={() => copy(denoUri, "VLESS URI")} className="rs-btn flex-1">Копировать URI</button>
              <button
                type="button"
                disabled={!host.trim()}
                onClick={() => {
                  onImportUri(denoUri);
                  onClose();
                }}
                className="rs-btn-primary flex-1"
              >
                Импортировать
              </button>
            </div>
          </div>
        )}

        {mode === "vps" && (
          <div className="space-y-2 text-[10px]">
            <p className="text-rs-muted">
              Самый устойчивый к ТСПУ вариант на любом зарубежном Ubuntu/Debian VPS. Скопируйте{" "}
              <span className="font-mono text-rs-text">scripts/deploy-independent-relay/vps-reality-setup.sh</span> и выполните:
            </p>
            <pre className="overflow-x-auto rounded-lg bg-slate-950/70 p-2 font-mono text-[9px] text-slate-200">{vpsCmd}</pre>
            <button type="button" onClick={() => copy(vpsCmd, "Команда VPS")} className="rs-btn-primary w-full">
              Копировать команду
            </button>
            <p className="text-[9px] text-rs-muted">
              Скрипт выведет готовый <span className="font-mono">vless://...</span> — вставьте его на вкладке «Серверы» кнопкой «Из буфера».
            </p>
          </div>
        )}

        {mode === "ssh" && (
          <div className="space-y-2 text-[10px]">
            <p className="text-rs-muted">Работает с любым SSH-сервером без установки VPN-ПО.</p>
            <div className="flex gap-1">
              <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="IP / хост сервера" className="rs-input flex-1" />
              <input value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} placeholder="22" className="rs-input w-16" />
            </div>
            <div className="flex gap-1">
              <input value={user} onChange={(e) => setUser(e.target.value)} placeholder="Пользователь" className="rs-input flex-1" />
              <input type="password" value={pass} onChange={(e) => setPass(e.target.value)} placeholder="Пароль" className="rs-input flex-1" />
            </div>
            <div className="flex gap-1.5">
              <button type="button" onClick={() => copy(sshUri, "SSH URI")} className="rs-btn flex-1">Копировать URI</button>
              <button
                type="button"
                disabled={!host.trim() || !user.trim() || !pass}
                onClick={() => {
                  onImportUri(sshUri);
                  onClose();
                }}
                className="rs-btn-primary flex-1"
              >
                Импортировать
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
