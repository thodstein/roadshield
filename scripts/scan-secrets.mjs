#!/usr/bin/env node
// RoadShield secret scan (P1.9): downloads a pinned gitleaks release on demand into
// tools/gitleaks/ (gitignored) and scans the repository working tree with .gitleaks.toml.
//
// Usage: node scripts/scan-secrets.mjs [--version 8.28.0]

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};
const version = opt("--version", "8.28.0");
const toolsDir = path.join(root, "tools", "gitleaks");
const exe = process.env.GITLEAKS_BIN || path.join(toolsDir, "gitleaks.exe");

async function ensureBinary() {
  if (fs.existsSync(exe)) return;
  fs.mkdirSync(toolsDir, { recursive: true });
  const api = await fetch(`https://api.github.com/repos/gitleaks/gitleaks/releases/tags/v${version}`, {
    headers: { "user-agent": "roadshield-secrets", accept: "application/vnd.github+json" },
  });
  if (!api.ok) throw new Error(`GitHub API ${api.status} for gitleaks v${version}`);
  const release = await api.json();
  const asset = (release.assets || []).find((a) => /windows_x64\.zip$/i.test(a.name));
  if (!asset) throw new Error(`no windows_x64 asset in gitleaks v${version}`);
  const zipPath = path.join(toolsDir, "gitleaks.zip");
  const bin = await fetch(asset.browser_download_url);
  if (!bin.ok) throw new Error(`download failed: HTTP ${bin.status}`);
  fs.writeFileSync(zipPath, Buffer.from(await bin.arrayBuffer()));
  execFileSync("tar", ["-xf", zipPath, "-C", toolsDir], { stdio: "inherit" });
  if (!fs.existsSync(exe)) throw new Error(`gitleaks.exe missing after extraction: ${exe}`);
  console.log(`gitleaks v${version} installed -> ${exe}`);
}

await ensureBinary();
const scanArgs = ["detect", "--no-git", "--source", root, "--config", path.join(root, ".gitleaks.toml"), "--redact", "--exit-code", "1", "--verbose"];
console.log(`gitleaks ${version}: scanning ${root}`);
try {
  execFileSync(exe, scanArgs, { stdio: "inherit", cwd: root });
  console.log("gitleaks: no leaks found");
} catch (err) {
  process.exit(typeof err.status === "number" ? err.status : 1);
}
