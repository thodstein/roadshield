#!/usr/bin/env node
// Sync RoadShield DNS candidates from DNSCrypt/dnscrypt-resolvers.
// Fetches the public resolver list via GitHub API, decodes DNS stamps (sdns://) for
// DoH/DoT/DoQ, probes each resolver with a real DNS query for example.com A, and
// prints/writes a markdown report of reachable candidates for manual inclusion into
// RoadShieldDnsCatalog (Kotlin) and CLEAN_SMART_DNS_PRESETS (Rust).
//
// Usage:
//   node scripts/sync-dns-resolvers.mjs [--limit N] [--timeout MS] [--out docs/DNS-CANDIDATES.md]
//   node scripts/sync-dns-resolvers.mjs --no-probe

import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};
const limit = Number(opt("--limit", "60"));
const timeoutMs = Number(opt("--timeout", "4000"));
const outFile = opt("--out", "");
const probe = !args.includes("--no-probe");

const SOURCE =
  "https://api.github.com/repos/DNSCrypt/dnscrypt-resolvers/contents/v3/public-resolvers.md";

function b64urlDecode(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(normalized + "=".repeat((4 - (normalized.length % 4)) % 4), "base64");
}

function readVarint(buf, pos) {
  let result = 0;
  let shift = 0;
  let p = pos;
  while (p < buf.length) {
    const b = buf[p++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: result >>> 0, pos: p };
    shift += 7;
    if (shift > 35) break;
  }
  return null;
}

function readLp(buf, pos) {
  const len = readVarint(buf, pos);
  if (!len || len.pos + len.value > buf.length) return null;
  return { value: buf.subarray(len.pos, len.pos + len.value), pos: len.pos + len.value };
}

function skipVlps(buf, pos) {
  let p = pos;
  while (p < buf.length) {
    const len = readVarint(buf, p);
    if (!len) return null;
    p = len.pos;
    if (len.value === 0) return p;
    p += len.value;
    if (p > buf.length) return null;
  }
  return null;
}

/** Decodes DNS Stamps: 0x02=DoH, 0x03=DoT, 0x04=DoQ. Returns null for other protocols. */
function decodeStamp(stamp) {
  if (!stamp.startsWith("sdns://")) return null;
  let buf;
  try {
    buf = b64urlDecode(stamp.slice("sdns://".length));
  } catch {
    return null;
  }
  if (buf.length < 2) return null;
  const proto = buf[0];
  if (![0x02, 0x03, 0x04].includes(proto)) return null;
  // DNS Stamp v1: [proto:1][props:8 little-endian][addr LP][hashes VLP][hostname LP][path LP for DoH].
  const propsLen = 8;
  if (buf.length < 1 + propsLen + 1) return null;
  let pos = 1 + propsLen;
  const addr = readLp(buf, pos);
  if (!addr) return null;
  pos = addr.pos;
  const hashesEnd = skipVlps(buf, pos);
  if (hashesEnd === null) return null;
  pos = hashesEnd;
  const hostname = readLp(buf, pos);
  if (!hostname) return null;
  pos = hostname.pos;
  let path = "";
  if (proto === 0x02) {
    const p = readLp(buf, pos);
    if (p) path = p.value.toString("utf8");
  }
  const host = hostname.value.toString("utf8").trim();
  if (!host) return null;
  const protocol = proto === 0x02 ? "DOH" : proto === 0x03 ? "DOT" : "DOQ";
  return { protocol, host, path: path || (proto === 0x02 ? "/dns-query" : "") };
}

function buildDnsQuery(name) {
  const labels = name.split(".").filter(Boolean);
  const parts = [Buffer.from([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])];
  for (const label of labels) {
    const b = Buffer.from(label, "ascii");
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0x00, 0x00, 0x01, 0x00, 0x01]));
  return Buffer.concat(parts);
}

function dnsResponseOk(buf) {
  return buf.length >= 12 && (buf[3] & 0x0f) === 0;
}

async function probeDoh(host, path) {
  const query = buildDnsQuery("example.com");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const started = Date.now();
    const res = await fetch(`https://${host}${path}`, {
      method: "POST",
      headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
      body: query,
      signal: controller.signal,
      redirect: "manual",
    });
    const body = Buffer.from(await res.arrayBuffer());
    return { ok: res.status === 200 && dnsResponseOk(body), latencyMs: Date.now() - started, detail: `HTTP ${res.status}` };
  } catch (err) {
    return { ok: false, detail: err.name === "AbortError" ? "timeout" : err.message };
  } finally {
    clearTimeout(timer);
  }
}

function probeTcpDns(host, port, useTls) {
  return new Promise((resolve) => {
    const query = buildDnsQuery("example.com");
    const framed = Buffer.concat([Buffer.from([query.length >> 8, query.length & 0xff]), query]);
    const started = Date.now();
    const socket = useTls
      ? tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs })
      : net.connect({ host, port });
    let settled = false;
    const finish = (ok, detail) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
      resolve({ ok, latencyMs: Date.now() - started, detail });
    };
    socket.setTimeout(timeoutMs, () => finish(false, "timeout"));
    socket.on("error", (err) => finish(false, err.code || err.message));
    socket.on(useTls ? "secureConnect" : "connect", () => socket.write(framed));
    let received = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      received = Buffer.concat([received, chunk]);
      if (received.length >= 14) {
        const len = received.readUInt16BE(0);
        if (received.length >= 2 + len) {
          finish(dnsResponseOk(received.subarray(2, 2 + len)), `len=${len}`);
        }
      }
    });
  });
}

async function probeEndpoint(entry) {
  if (entry.protocol === "DOH") return probeDoh(entry.host, entry.path);
  if (entry.protocol === "DOT") return probeTcpDns(entry.host, 853, true);
  return probeTcpDns(entry.host, 853, false);
}

async function main() {
  const res = await fetch(SOURCE, {
    headers: { "user-agent": "roadshield-dns-sync", accept: "application/vnd.github+json" },
  });
  if (!res.ok) throw new Error(`GitHub API ${res.status}`);
  const meta = await res.json();
  const markdown = Buffer.from(meta.content || "", "base64").toString("utf8");

  const seen = new Set();
  const entries = [];
  for (const match of markdown.matchAll(/sdns:\/\/[A-Za-z0-9_=-]+/g)) {
    const decoded = decodeStamp(match[0]);
    if (!decoded) continue;
    if (decoded.protocol !== "DOH" && decoded.protocol !== "DOT" && decoded.protocol !== "DOQ") continue;
    const key = `${decoded.protocol}:${decoded.host}${decoded.path}`;
    if (seen.has(key)) continue;
    seen.add(key);
    entries.push(decoded);
  }
  console.log(`decoded endpoints: ${entries.length} (DoH/DoT/DoQ)`);
  const sample = entries.slice(0, limit);

  const rows = [];
  if (!probe) {
    for (const e of sample) rows.push({ ...e, ok: null, latencyMs: null, detail: "not probed" });
  } else {
    const workers = 8;
    let index = 0;
    await Promise.all(
      Array.from({ length: workers }, async () => {
        while (index < sample.length) {
          const entry = sample[index++];
          const probeResult = await probeEndpoint(entry);
          rows.push({ ...entry, ...probeResult });
        }
      }),
    );
  }
  rows.sort((a, b) => {
    if (a.ok !== b.ok) return a.ok ? -1 : 1;
    return (a.latencyMs ?? 1e9) - (b.latencyMs ?? 1e9);
  });

  const reachable = rows.filter((r) => r.ok);
  console.log(`reachable: ${reachable.length}/${rows.length}`);
  for (const r of reachable.slice(0, 12)) {
    console.log(`OK  ${r.protocol.padEnd(3)} ${r.host}${r.path || ""} ${r.latencyMs}ms`);
  }

  if (outFile) {
    const lines = [
      "# RoadShield DNS candidates from DNSCrypt/dnscrypt-resolvers",
      "",
      `Generated: ${new Date().toISOString()} · source: \`DNSCrypt/dnscrypt-resolvers\` · probed: ${probe ? "yes" : "no"}`,
      "",
      "| Protocol | Host | Path | Status | Latency | Detail |",
      "|---|---|---|---:|---:|---|",
      ...rows.map(
        (r) =>
          `| ${r.protocol} | \`${r.host}\` | ${r.path ? `\`${r.path}\`` : "—"} | ${r.ok ? "OK" : r.ok === false ? "FAIL" : "—"} | ${
            r.latencyMs != null ? `${r.latencyMs} ms` : "—"
          } | ${r.detail || ""} |`,
      ),
      "",
      "> Add live OK rows to `RoadShieldDnsCatalog` (Kotlin) and `CLEAN_SMART_DNS_PRESETS` (Rust), then run",
      "> `:core-network:test`, `cargo test`, and verify the generated config with `sing-box check`.",
      "",
    ];
    fs.writeFileSync(outFile, lines.join("\n"), "utf8");
    console.log(`written: ${outFile}`);
  }
}

main().catch((err) => {
  console.error("sync-dns-resolvers failed:", err.message);
  process.exit(1);
});
