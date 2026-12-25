import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const REGISTRATION_URL = "https://api.cloudflareclient.com/v0a5641/reg";
const CLIENT_VERSION = "a-6.38.9-5641";
const USER_AGENT = "1.1.1.1/6.38.9-5641 (Android 16.0.0)";
const WARP_ENDPOINT_HOST = "162.159.192.1";
const WARP_ENDPOINT_PORT = 2408;
const PROXY_PORT = 18080;
const AMNEZIA_PRESET = { jc: 4, jmin: 40, jmax: 80, s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 };

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function generateX25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const publicJwk = publicKey.export({ format: "jwk" });
  const privateJwk = privateKey.export({ format: "jwk" });
  const publicRaw = Buffer.from(publicJwk.x, "base64url");
  const privateRaw = Buffer.from(privateJwk.d, "base64url");
  if (publicRaw.length !== 32 || privateRaw.length !== 32) {
    throw new Error("unexpected X25519 key length");
  }
  return {
    publicKeyBase64: publicRaw.toString("base64"),
    privateKeyBase64: privateRaw.toString("base64"),
  };
}

function decodeFlexibleBase64(value) {
  const normalized = value.trim().replaceAll("-", "+").replaceAll("_", "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const decoded = Buffer.from(padded, "base64");
  if (decoded.length === 0) {
    throw new Error("empty base64 value");
  }
  return decoded;
}

function parseRegistration(json, keys) {
  const config = json?.config;
  const iface = config?.interface;
  const addresses = iface?.addresses;
  const ipv4 = typeof addresses?.v4 === "string" ? addresses.v4.trim() : "";
  const ipv6 = typeof addresses?.v6 === "string" ? addresses.v6.trim() : "";
  const peer = Array.isArray(config?.peers) ? config.peers[0] : null;
  const peerPublicRaw = typeof peer?.public_key === "string" ? peer.public_key.trim() : "";
  const clientId = typeof config?.client_id === "string" && config.client_id.trim()
    ? config.client_id.trim()
    : typeof json?.client_id === "string"
      ? json.client_id.trim()
      : "";
  if (!ipv4 || !ipv6 || !peerPublicRaw || !clientId) {
    throw new Error("incomplete WARP registration response");
  }
  const peerKey = decodeFlexibleBase64(peerPublicRaw);
  if (peerKey.length !== 32) {
    throw new Error("unexpected WARP peer key length");
  }
  const clientBytes = decodeFlexibleBase64(clientId);
  if (clientBytes.length < 3) {
    throw new Error("WARP client_id is too short");
  }
  return {
    privateKeyBase64: keys.privateKeyBase64,
    publicKeyBase64: keys.publicKeyBase64,
    peerPublicKeyBase64: peerKey.toString("base64"),
    ipv4Address: ipv4,
    ipv6Address: ipv6,
    reserved: [clientBytes[0], clientBytes[1], clientBytes[2]],
    clientId,
  };
}

async function registerThrowawayWarp(keys) {
  const body = JSON.stringify({
    key: keys.publicKeyBase64,
    install_id: "",
    fcm_token: "",
    tos: new Date().toISOString(),
    model: "Android",
    serial_number: "",
    locale: "en_US",
    os_version: "16",
    key_type: "curve25519",
    tunnel_type: "wireguard",
  });
  let lastError = new Error("registration did not run");
  for (let attempt = 0; attempt < 4; attempt += 1) {
    if (attempt > 0) {
      await sleep(1000 * attempt);
    }
    try {
      const response = await fetch(REGISTRATION_URL, {
        method: "POST",
        headers: {
          "CF-Client-Version": CLIENT_VERSION,
          "User-Agent": USER_AGENT,
          "Content-Type": "application/json; charset=utf-8",
        },
        body,
        signal: AbortSignal.timeout(25000),
      });
      if (!response.ok) {
        lastError = new Error(`WARP registration HTTP ${response.status}`);
        if (response.status === 429 || response.status >= 500) continue;
        throw lastError;
      }
      const json = await response.json();
      const rootKeys = Object.keys(json).sort().join(",");
      const configKeys = Object.keys(json?.config ?? {}).sort().join(",");
      const interfaceKeys = Object.keys(json?.config?.interface ?? {}).sort().join(",");
      console.log(
        `[warp-smoke] registration fields: root=[${rootKeys}] config=[${configKeys}] interface=[${interfaceKeys}]`,
      );
      return parseRegistration(json, keys);
    } catch (error) {
      lastError = error;
      if (error instanceof Error && /^WARP registration HTTP (4\d\d)$/.test(error.message)) {
        throw error;
      }
    }
  }
  throw lastError;
}

function ipv6Cidr(value) {
  const trimmed = value.trim();
  return trimmed.includes("/") ? trimmed : `${trimmed}/128`;
}

function buildSingBoxConfig(registration) {
  return {
    log: { level: "warn", timestamp: true },
    inbounds: [
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: PROXY_PORT,
      },
    ],
    endpoints: [
      {
        type: "wireguard",
        tag: "warp-amnezia-out",
        mtu: 1280,
        address: [`${registration.ipv4Address}/32`, ipv6Cidr(registration.ipv6Address)],
        private_key: registration.privateKeyBase64,
        peers: [
          {
            address: WARP_ENDPOINT_HOST,
            port: WARP_ENDPOINT_PORT,
            public_key: registration.peerPublicKeyBase64,
            allowed_ips: ["0.0.0.0/0", "::/0"],
            reserved: registration.reserved,
          },
        ],
        ...AMNEZIA_PRESET,
      },
    ],
    outbounds: [{ type: "direct", tag: "direct" }],
    route: { final: "warp-amnezia-out" },
  };
}

function probeTrace() {
  const result = spawnSync(
    "curl",
    [
      "-fsS",
      "--max-time",
      "20",
      "--proxy",
      `http://127.0.0.1:${PROXY_PORT}`,
      "https://www.cloudflare.com/cdn-cgi/trace",
    ],
    { encoding: "utf8", timeout: 25000 },
  );
  if (result.status !== 0) return { ok: false, error: (result.stderr || "curl failed").trim().slice(0, 200) };
  const body = result.stdout || "";
  const warp = /^warp=(.+)$/m.exec(body)?.[1]?.trim() ?? "";
  const colo = /^colo=(.+)$/m.exec(body)?.[1]?.trim() ?? "";
  return { ok: warp === "on", warp, colo, body: warp === "on" ? "" : body.slice(0, 200) };
}

function redact(text, secrets) {
  let result = text;
  for (const secret of secrets) {
    if (secret && secret.length >= 8) {
      result = result.replaceAll(secret, "***");
    }
  }
  return result;
}

async function main() {
  const singBoxPath = process.argv[2];
  if (!singBoxPath) {
    console.error("usage: node scripts/warp-ci-smoke.mjs <sing-box-binary>");
    process.exit(2);
  }
  const keys = generateX25519KeyPair();
  const registration = await registerThrowawayWarp(keys);
  console.log(
    `[warp-smoke] registration OK (reserved=${registration.reserved.length} bytes, peer key accepted)`,
  );
  const secretsToRedact = [
    registration.privateKeyBase64,
    registration.publicKeyBase64,
    registration.peerPublicKeyBase64,
    registration.clientId,
  ];
  let tempDir = null;
  let child = null;
  try {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "roadshield-warp-smoke-"));
    const configPath = path.join(tempDir, "config.json");
    const config = buildSingBoxConfig(registration);
    fs.writeFileSync(configPath, `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
    let logs = "";
    child = spawn(singBoxPath, ["run", "-c", configPath], {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const appendLog = (chunk) => {
      logs = (logs + chunk.toString("utf8")).slice(-20000);
    };
    child.stdout.on("data", appendLog);
    child.stderr.on("data", appendLog);
    let childExit = null;
    child.once("exit", (code, signal) => {
      childExit = code !== null ? `code ${code}` : `signal ${signal}`;
    });
    child.once("error", (error) => {
      childExit = `spawn error: ${error.message}`;
    });
    let success = false;
    for (let attempt = 0; attempt < 20; attempt += 1) {
      if (childExit !== null) break;
      const probe = probeTrace();
      if (probe.ok) {
        console.log(`[warp-smoke] cloudflare trace warp=on via AmneziaWG (colo=${probe.colo || "unknown"})`);
        success = true;
        break;
      }
      await sleep(2000);
    }
    if (!success) {
      const lastProbe = probeTrace();
      console.error(
        `[warp-smoke] FAILED: trace warp did not become on (last status=${lastProbe.warp || "n/a"}, error=${lastProbe.error || "n/a"}, sing-box exit=${childExit ?? "running"})`,
      );
      if (logs.trim()) {
        console.error(redact(logs.trim().slice(-4000), secretsToRedact));
      }
      process.exitCode = 1;
    }
  } finally {
    if (child && child.exitCode === null && child.signalCode === null) {
      child.kill("SIGTERM");
      await sleep(1500);
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGKILL");
      }
    }
    if (tempDir) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  }
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`[warp-smoke] ERROR: ${message}`);
  process.exit(1);
});
