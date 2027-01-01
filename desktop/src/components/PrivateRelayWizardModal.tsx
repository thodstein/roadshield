import { useState } from "react";
import { Button, Modal } from "./ui";
import { Icon } from "./icons";

type RelayMode = "deno" | "vps" | "ssh";

const MODES: { id: RelayMode; label: string }[] = [
  { id: "deno", label: "Deno Deploy" },
  { id: "vps", label: "VPS Reality" },
  { id: "ssh", label: "SSH-туннель" },
];

export function PrivateRelayWizardModal({
  onImportUri,
  onNotify,
  onClose,
}: {
  onImportUri: (uri: string) => void;
  onNotify: (msg: string) => void;
  onClose: () => void;
}) {
  const [mode, setMode] = useState<RelayMode>("deno");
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
    <Modal title="Мастер личного релея" icon="wand" onClose={onClose} width={520}>
      <p className="-mt-1 text-[11.5px] text-[rgb(var(--rs-muted))]">
        Собственный канал без зависимости от публичных подборок и Cloudflare.
      </p>

      <div className="segmented" role="tablist" aria-label="Тип релея">
        {MODES.map((m) => (
          <button
            key={m.id}
            type="button"
            role="tab"
            aria-selected={mode === m.id}
            aria-pressed={mode === m.id}
            onClick={() => setMode(m.id)}
          >
            {m.label}
          </button>
        ))}
      </div>

      {mode === "deno" && (
        <div className="flex flex-col gap-2.5">
          <p className="t-sm t-muted">
            1. Создайте проект на <span className="mono text-[rgb(var(--rs-text))]">dash.deno.com</span> и
            вставьте{" "}
            <span className="mono text-[rgb(var(--rs-text))]">scripts/deploy-independent-relay/deno-vless.ts</span>.
          </p>
          <div className="field">
            <label className="field-label" htmlFor="relay-uuid">UUID релея</label>
            <div className="flex gap-1.5">
              <input id="relay-uuid" value={uuid} readOnly className="input input-mono" />
              <Button size="sm" onClick={() => setUuid(crypto.randomUUID())} icon="refresh">
                Новый
              </Button>
              <Button size="sm" onClick={() => copy(uuid, "UUID")} icon="copy" aria-label="Копировать UUID" />
            </div>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="relay-host">Домен проекта</label>
            <input
              id="relay-host"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="my-relay.deno.dev"
              className="input"
            />
          </div>
          <pre className="code-block">{denoUri}</pre>
          <div className="flex gap-2">
            <Button block icon="copy" onClick={() => copy(denoUri, "VLESS URI")}>
              Копировать URI
            </Button>
            <Button
              variant="primary"
              block
              iconRight="arrow-right"
              disabled={!host.trim()}
              onClick={() => {
                onImportUri(denoUri);
                onClose();
              }}
            >
              Импортировать
            </Button>
          </div>
        </div>
      )}

      {mode === "vps" && (
        <div className="flex flex-col gap-2.5">
          <p className="t-sm t-muted">
            Самый устойчивый к ТСПУ вариант на любом зарубежном Ubuntu/Debian VPS. Скопируйте{" "}
            <span className="mono text-[rgb(var(--rs-text))]">
              scripts/deploy-independent-relay/vps-reality-setup.sh
            </span>{" "}
            и выполните:
          </p>
          <pre className="code-block">{vpsCmd}</pre>
          <Button variant="primary" block icon="copy" onClick={() => copy(vpsCmd, "Команда VPS")}>
            Копировать команду
          </Button>
          <p className="text-[10.5px] leading-relaxed text-[rgb(var(--rs-muted))]">
            Скрипт выведет готовый <span className="mono">vless://...</span> — вставьте его на вкладке
            «Серверы» кнопкой «Из буфера».
          </p>
        </div>
      )}

      {mode === "ssh" && (
        <div className="flex flex-col gap-2.5">
          <p className="t-sm t-muted">Работает с любым SSH-сервером без установки VPN-ПО.</p>
          <div className="grid grid-cols-[1fr_84px] gap-2">
            <div className="field">
              <label className="field-label" htmlFor="ssh-host">IP / хост</label>
              <input id="ssh-host" value={host} onChange={(e) => setHost(e.target.value)} placeholder="server.example.com" className="input" />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ssh-port">Порт</label>
              <input id="ssh-port" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} inputMode="numeric" className="input input-mono" />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="field">
              <label className="field-label" htmlFor="ssh-user">Пользователь</label>
              <input id="ssh-user" value={user} onChange={(e) => setUser(e.target.value)} className="input" />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ssh-pass">Пароль</label>
              <input id="ssh-pass" type="password" value={pass} onChange={(e) => setPass(e.target.value)} className="input" />
            </div>
          </div>
          <div className="flex gap-2">
            <Button block icon="copy" onClick={() => copy(sshUri, "SSH URI")}>
              Копировать URI
            </Button>
            <Button
              variant="primary"
              block
              iconRight="arrow-right"
              disabled={!host.trim() || !user.trim() || !pass}
              onClick={() => {
                onImportUri(sshUri);
                onClose();
              }}
            >
              Импортировать
            </Button>
          </div>
        </div>
      )}
    </Modal>
  );
}
