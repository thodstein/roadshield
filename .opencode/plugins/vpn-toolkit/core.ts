// RoadShield vpn-toolkit — pure validation core (no OpenCode runtime imports).
// Used by .opencode/plugins/vpn-toolkit/index.ts and scripts/vpn-gates.mjs / scripts/test-vpn-toolkit.mjs.
// Node 24 executes this file directly via built-in TypeScript type stripping (erasable syntax only).

import { readdir, readFile, stat } from "node:fs/promises";
import { basename, extname, join, relative } from "node:path";
import vm from "node:vm";

export interface Issue {
  rule: string;
  file?: string;
  line?: number;
  message: string;
}

export interface GatesReport {
  ok: boolean;
  root: string;
  scannedFiles: number;
  errors: Issue[];
  warnings: Issue[];
}

export interface SingboxReport {
  ok: boolean;
  source: string;
  checks: number;
  errors: string[];
  warnings: string[];
}

export interface PacCaseResult {
  name: string;
  host: string;
  expected: "strict" | "fallback" | "direct";
  actual: string;
  pass: boolean;
}

export interface PacReport {
  ok: boolean;
  source: string;
  errors: string[];
  warnings: string[];
  cases: PacCaseResult[];
  strictProxy: string;
  fallbackProxy: string;
}

export const WARP_PEER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

export const CLAUDE_DOMAINS = [
  "anthropic.com",
  "claude.ai",
  "claude.com",
  "servd-anthropic-website.b-cdn.net",
];

export const OPENAI_DOMAINS = [
  "openai.com",
  "chatgpt.com",
  "oaistatic.com",
  "oaiusercontent.com",
  "auth0.openai.com",
  "ai.com",
  "sora.com",
];

export const GOOGLE_AI_DOMAINS = [
  "gemini.google.com",
  "generativelanguage.googleapis.com",
  "aistudio.google.com",
  "makersuite.google.com",
  "alkalimakersuite-pa.clients6.google.com",
  "antigravity.google",
  "labs.google",
  "deepmind.google",
  "proactivebackend-pa.googleapis.com",
  "geller-pa.googleapis.com",
  "flow.google",
  "flow.google.com",
  "flowmusic.google",
  "aisandbox-pa.googleapis.com",
  "notebooklm.google.com",
  "notebooklm.google",
  "jules.google.com",
  "studio.firebase.google.com",
  "ai.google.dev",
];

export const TELEGRAM_DOMAINS = [
  "telegram.org",
  "t.me",
  "tdesktop.com",
  "telegra.ph",
  "telesco.pe",
  "telegram.me",
  "cdn-telegram.org",
];

export const TELEGRAM_CIDRS = [
  "91.108.4.0/22",
  "91.108.8.0/22",
  "91.108.12.0/22",
  "91.108.16.0/22",
  "91.108.20.0/22",
  "91.108.56.0/22",
  "149.154.160.0/20",
  "2001:b28:f23d::/48",
  "2001:b28:f23f::/48",
  "2001:67c:4e8::/48",
];

export const YOUTUBE_DOMAINS = [
  "youtube.com",
  "youtu.be",
  "googlevideo.com",
  "ytimg.com",
  "ggpht.com",
  "youtubei.googleapis.com",
];

export const DIRECT_TLDS = [".ru", ".xn--p1ai", ".su", ".by"];

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const uuidRe = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/;
const placeholderAngleRe = /<[A-Z][A-Z0-9_]*>/g;
const placeholderMustacheRe = /\{\{[A-Z0-9_]+\}\}/g;

function toPosix(p: string): string {
  return p.replace(/\\/g, "/");
}

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isTestPath(rel: string): boolean {
  const p = toPosix(rel).toLowerCase();
  return (
    p.includes("/src/test/") ||
    p.includes("/test/") ||
    p.includes("/tests/") ||
    p.includes("/testdata/") ||
    p.includes("/fixtures/") ||
    p.endsWith("test.kt") ||
    p.endsWith("_test.go") ||
    p.endsWith(".test.ts") ||
    p.endsWith(".test.tsx") ||
    p.endsWith(".test.js") ||
    p.endsWith(".spec.ts") ||
    p.endsWith(".spec.js") ||
    p.endsWith(".d.ts")
  );
}

// ---------------------------------------------------------------------------
// Gates
// ---------------------------------------------------------------------------

const PYTHON_EXT = new Set([".py", ".pyw"]);
const SKIP_DIRS_PYTHON = new Set([
  "node_modules",
  ".git",
  ".gradle",
  ".idea",
  ".dart_tool",
  "__pycache__",
  ".venv",
  "venv",
  "target",
  "build",
  "dist",
  "out",
  "coverage",
  ".cache",
  ".tools",
]);

const CODE_EXT = new Set([
  ".kt",
  ".kts",
  ".java",
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".rs",
  ".go",
  ".ps1",
  ".psm1",
  ".sh",
  ".bash",
  ".gradle",
  ".toml",
  ".json",
  ".jsonc",
  ".yaml",
  ".yml",
  ".xml",
  ".html",
  ".css",
  ".sql",
]);

const SKIP_DIRS_CODE = new Set([
  ...SKIP_DIRS_PYTHON,
  ".opencode",
  "docs",
  ".vscode",
]);

const SKIP_FILES = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lockb",
  "Cargo.lock",
]);

const MAX_SCAN_BYTES = 1024 * 1024;

async function walk(root: string, dir: string, skipDirs: Set<string>, skipFiles: Set<string>, out: string[]): Promise<void> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (skipDirs.has(entry.name)) continue;
      await walk(root, full, skipDirs, skipFiles, out);
    } else if (entry.isFile()) {
      if (skipFiles.has(entry.name)) continue;
      out.push(full);
    }
  }
}

export async function runGates(options: { root?: string } = {}): Promise<GatesReport> {
  const root = options.root ?? process.cwd();
  const errors: Issue[] = [];
  const warnings: Issue[] = [];

  // 1. Python files anywhere in the repository (excluding vendor/build dirs).
  const allFiles: string[] = [];
  await walk(root, root, SKIP_DIRS_PYTHON, new Set(), allFiles);
  for (const file of allFiles) {
    const rel = toPosix(relative(root, file));
    if (PYTHON_EXT.has(extname(file).toLowerCase())) {
      errors.push({ rule: "python-file", file: rel, message: "Python files are forbidden in this repository" });
    }
    if (basename(file).toLowerCase() === "pyproject.toml" || basename(file).toLowerCase() === "requirements.txt") {
      errors.push({ rule: "python-file", file: rel, message: "Python project/dependency files are forbidden" });
    }
  }

  // 2. Code scan: forbidden markers, stubs, hardcoded secrets, UUID literals.
  const codeFiles: string[] = [];
  await walk(root, root, SKIP_DIRS_CODE, SKIP_FILES, codeFiles);

  const forbiddenPatterns: Array<{ re: RegExp; label: string }> = [
    { re: /\bTODO\b/, label: "forbidden marker" },
    { re: /\bFIXME\b/, label: "forbidden marker" },
    { re: /\bXXX\b/, label: "forbidden marker" },
    { re: /\bNotImplementedError\b|\bUnimplementedError\b|\bNotImplemented\b/, label: "stub marker" },
    { re: /not\s+implemented/i, label: "stub marker" },
    { re: /заглушк/i, label: "stub marker" },
  ];

  const secretLiteralRe =
    /\b(password|passwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|private[_-]?key|uuid)\b\s*[:=]\s*["']([^"'\r\n]{8,})["']/i;
  const privateKeyBlockRe = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
  const privateKeyAssignRe = /private_key\s*[:=]\s*["'][A-Za-z0-9+/]{40,}={0,2}["']/;

  let scannedFiles = 0;

  for (const file of codeFiles) {
    const rel = toPosix(relative(root, file));
    const ext = extname(file).toLowerCase();
    if (!CODE_EXT.has(ext)) continue;
    let info;
    try {
      info = await stat(file);
    } catch {
      continue;
    }
    if (!info.isFile() || info.size > MAX_SCAN_BYTES) continue;
    let text: string;
    try {
      text = await readFile(file, "utf8");
    } catch {
      continue;
    }
    if (text.includes("\u0000")) continue;
    scannedFiles++;

    // 2a. Forbidden markers / stub markers.
    // Windows service API enum variant ServiceControlHandlerResult::NotImplemented is a real
    // platform response for unsupported SCM controls, not a project stub.
    const markerText = text.replaceAll(
      "ServiceControlHandlerResult::NotImplemented",
      "ServiceControlHandlerResult::UnsupportedControl",
    );
    for (const { re, label } of forbiddenPatterns) {
      const globalRe = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
      let m: RegExpExecArray | null;
      while ((m = globalRe.exec(markerText)) !== null) {
        errors.push({
          rule: "forbidden-marker",
          file: rel,
          line: lineOf(text, m.index),
          message: `${label}: "${m[0]}"`,
        });
        if (m[0].length === 0) break;
      }
    }

    // 2b. Hardcoded secrets (tests are excluded: test doubles and vectors are allowed there).
    if (!isTestPath(rel)) {
      const uuidMatch = uuidRe.exec(text);
      if (uuidMatch) {
        errors.push({
          rule: "hardcoded-uuid",
          file: rel,
          line: lineOf(text, uuidMatch.index),
          message: "UUID literal in source code; use a placeholder or secret storage",
        });
      }
      const pkBlock = privateKeyBlockRe.exec(text);
      if (pkBlock) {
        errors.push({
          rule: "private-key",
          file: rel,
          line: lineOf(text, pkBlock.index),
          message: "PEM private key block in source code",
        });
      }
      const pkAssign = privateKeyAssignRe.exec(text);
      if (pkAssign) {
        errors.push({
          rule: "private-key",
          file: rel,
          line: lineOf(text, pkAssign.index),
          message: "Hardcoded private_key literal",
        });
      }
      const secretRe = new RegExp(secretLiteralRe.source, "gi");
      let sm: RegExpExecArray | null;
      while ((sm = secretRe.exec(text)) !== null) {
        const key = sm[1].toLowerCase();
        const value = sm[2];
        if (value.includes("<") || value.includes("{{") || value.includes("${") || value.includes("$(")) continue;
        if (value === "********" || value === "**********") continue;
        // Kotlin/TS type annotations such as password: String are not quoted and never reach here.
        if (key === "uuid" && /^[0-9a-fA-F-]+$/.test(value) && value.length >= 32) {
          // Already reported by hardcoded-uuid.
          continue;
        }
        errors.push({
          rule: "secret-literal",
          file: rel,
          line: lineOf(text, sm.index),
          message: `Possible hardcoded ${key} literal (length ${value.length})`,
        });
      }
    }
  }

  // 3. wrangler.toml: UUID must never be configured in [vars].
  const wranglerPath = join(root, "worker", "wrangler.toml");
  try {
    const wrangler = await readFile(wranglerPath, "utf8");
    let inVars = false;
    let lineNo = 0;
    for (const rawLine of wrangler.split(/\r?\n/)) {
      lineNo++;
      const line = rawLine.trim();
      if (line.startsWith("[")) {
        inVars = /^\[vars\]$/i.test(line);
        continue;
      }
      if (!inVars) continue;
      const varsAssignment = /^([A-Za-z0-9_-]+)\s*=\s*(.*)$/.exec(line);
      if (!varsAssignment) continue;
      const key = varsAssignment[1];
      const value = varsAssignment[2];
      if (/^uuid$/i.test(key)) {
        errors.push({
          rule: "wrangler-uuid-vars",
          file: "worker/wrangler.toml",
          line: lineNo,
          message: "UUID must not be set in [vars]; use `wrangler secret put UUID`",
        });
      } else if (uuidRe.test(value)) {
        errors.push({
          rule: "wrangler-uuid-vars",
          file: "worker/wrangler.toml",
          line: lineNo,
          message: "UUID literal in [vars]; use `wrangler secret put UUID`",
        });
      }
    }
  } catch {
    warnings.push({ rule: "wrangler-missing", file: "worker/wrangler.toml", message: "worker/wrangler.toml not found" });
  }

  // 4. Canonical sources presence.
  const requiredFiles = [
    "docs/reference/roadshield-v1.2.1-reference.json",
    "docs/reference/roadshield-v1.2.1-proxy.pac",
    "docs/requirements/TZ-v1.2.1.txt",
    "scripts/roadshield-windows-proxy.ps1",
    "worker/wrangler.toml",
    "worker/src/index.ts",
  ];
  for (const rel of requiredFiles) {
    try {
      await stat(join(root, rel));
    } catch {
      errors.push({ rule: "missing-canonical-file", file: rel, message: "Required canonical file is missing" });
    }
  }

  errors.sort((a, b) => (a.file ?? "").localeCompare(b.file ?? "") || (a.line ?? 0) - (b.line ?? 0));

  return {
    ok: errors.length === 0,
    root,
    scannedFiles,
    errors,
    warnings,
  };
}

export function formatGates(report: GatesReport): string {
  const lines: string[] = [];
  lines.push(
    `[vpn_gates] ${report.ok ? "PASS" : "FAIL"} — scanned ${report.scannedFiles} code files, errors: ${report.errors.length}, warnings: ${report.warnings.length}`,
  );
  if (report.errors.length > 0) {
    lines.push("ERRORS:");
    for (const issue of report.errors) {
      const loc = issue.file ? `${issue.file}${issue.line ? ":" + issue.line : ""}` : "<repo>";
      lines.push(`  - [${issue.rule}] ${loc}: ${issue.message}`);
    }
  }
  if (report.warnings.length > 0) {
    lines.push("WARNINGS:");
    for (const issue of report.warnings) {
      lines.push(`  - [${issue.rule}] ${issue.file ?? "<repo>"}: ${issue.message}`);
    }
  }
  if (report.ok) {
    lines.push("No Python files, forbidden markers, hardcoded secrets or wrangler [vars] UUIDs found.");
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// sing-box config validation
// ---------------------------------------------------------------------------

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

function isObject(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function asArray(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}

function asStringArray(v: unknown): string[] {
  return asArray(v).filter((x): x is string => typeof x === "string");
}

function hasPlaceholder(value: string): boolean {
  placeholderAngleRe.lastIndex = 0;
  placeholderMustacheRe.lastIndex = 0;
  return placeholderAngleRe.test(value) || placeholderMustacheRe.test(value);
}

function collectStrings(node: unknown, path: string, out: Array<{ path: string; value: string }>): void {
  if (typeof node === "string") {
    out.push({ path, value: node });
  } else if (Array.isArray(node)) {
    node.forEach((item, i) => collectStrings(item, `${path}[${i}]`, out));
  } else if (isObject(node)) {
    for (const [k, v] of Object.entries(node)) {
      collectStrings(v, path ? `${path}.${k}` : k, out);
    }
  }
}

const SINGBOX_REQUIRED_OUTBOUNDS: Array<{ tag: string; type: string }> = [
  { tag: "primary-auto-out", type: "urltest" },
  { tag: "telegram-out", type: "selector" },
  { tag: "claude-out", type: "selector" },
  { tag: "ai-general-out", type: "selector" },
  { tag: "youtube-out", type: "selector" },
  { tag: "warp-amnezia-out", type: "wireguard" },
  { tag: "cf-worker-vless-out", type: "vless" },
  { tag: "direct-out", type: "direct" },
  { tag: "ai-leak-guard-block", type: "block" },
];

const RULE_FAMILY_KEYS: Record<string, string[]> = {
  domain: ["domain", "domain_suffix", "domain_keyword", "domain_regex"],
  ip: ["ip_cidr", "geoip"],
  ruleset: ["rule_set"],
  geosite: ["geosite"],
};

function matcherFamilies(rule: JsonObject): string[] {
  const families: string[] = [];
  for (const [family, keys] of Object.entries(RULE_FAMILY_KEYS)) {
    if (keys.some((k) => k in rule)) families.push(family);
  }
  return families;
}

function walkRouteRules(rules: unknown[], outbound: string | null, onRule: (rule: JsonObject, effectiveOutbound: string | null) => void): void {
  for (const raw of rules) {
    if (!isObject(raw)) continue;
    const effective = typeof raw.outbound === "string" ? raw.outbound : outbound;
    onRule(raw, effective);
    if (raw.type === "logical" && Array.isArray(raw.rules)) {
      walkRouteRules(raw.rules as unknown[], effective, onRule);
    }
  }
}

export async function validateSingbox(input: {
  config?: string;
  path?: string;
  root?: string;
  allowPlaceholders?: boolean;
}): Promise<SingboxReport> {
  const root = input.root ?? process.cwd();
  const errors: string[] = [];
  const warnings: string[] = [];
  let checks = 0;
  let source = "inline";
  let rawText: string;

  if (typeof input.config === "string" && input.config.trim().length > 0) {
    rawText = input.config;
  } else {
    const relPath = input.path ?? "docs/reference/roadshield-v1.2.1-reference.json";
    source = relPath;
    try {
      rawText = await readFile(join(root, relPath), "utf8");
    } catch (err) {
      return {
        ok: false,
        source: relPath,
        checks: 0,
        errors: [`cannot read file: ${err instanceof Error ? err.message : String(err)}`],
        warnings: [],
      };
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    return {
      ok: false,
      source,
      checks: 0,
      errors: [`invalid JSON: ${err instanceof Error ? err.message : String(err)}`],
      warnings: [],
    };
  }
  if (!isObject(parsed)) {
    return { ok: false, source, checks: 0, errors: ["top-level JSON value must be an object"], warnings: [] };
  }
  const cfg = parsed;

  const allowPlaceholders = input.allowPlaceholders === true;

  // Placeholders audit.
  const allStrings: Array<{ path: string; value: string }> = [];
  collectStrings(cfg, "", allStrings);
  let placeholderCount = 0;
  for (const item of allStrings) {
    placeholderAngleRe.lastIndex = 0;
    placeholderMustacheRe.lastIndex = 0;
    const matches = [...(item.value.match(placeholderAngleRe) ?? []), ...(item.value.match(placeholderMustacheRe) ?? [])];
    if (matches.length === 0) continue;
    placeholderCount += matches.length;
    for (const match of matches) {
      if (allowPlaceholders) {
        warnings.push(`${item.path}: placeholder ${match} allowed (reference/template mode)`);
      } else {
        errors.push(`${item.path}: unfilled placeholder ${match}`);
      }
    }
  }
  if (placeholderCount > 0 && allowPlaceholders) {
    warnings.push(`${placeholderCount} placeholder(s) present — allowed for reference/template, must be substituted in a real config`);
  }

  const checkSecret = (value: unknown, path: string, required = true): void => {
    checks++;
    if (typeof value !== "string" || value.trim().length === 0) {
      if (required) errors.push(`${path}: must be a non-empty string`);
      return;
    }
    if (hasPlaceholder(value) && !allowPlaceholders) {
      errors.push(`${path}: placeholder must be replaced with a real runtime value`);
    }
  };

  const checkEq = (actual: unknown, expected: unknown, path: string): void => {
    checks++;
    if (actual !== expected) errors.push(`${path}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  };

  const checkIncludes = (list: unknown, expected: string, path: string): void => {
    checks++;
    const arr = asStringArray(list);
    if (!arr.includes(expected)) errors.push(`${path}: must include "${expected}"`);
  };

  // --- Outbounds ---
  const outboundsRaw = asArray(cfg.outbounds);
  if (outboundsRaw.length === 0) errors.push("outbounds: must be a non-empty array");
  const outbounds = new Map<string, JsonObject>();
  for (const ob of outboundsRaw) {
    checks++;
    if (!isObject(ob)) {
      errors.push("outbounds: every entry must be an object");
      continue;
    }
    const tag = typeof ob.tag === "string" ? ob.tag : "";
    if (!tag) {
      errors.push("outbounds: entry without tag");
      continue;
    }
    if (outbounds.has(tag)) errors.push(`outbounds: duplicate tag "${tag}"`);
    outbounds.set(tag, ob);
  }

  const hasOutbound = (tag: string): boolean => outbounds.has(tag);
  const refOutbound = (tag: unknown, path: string, required = true): void => {
    checks++;
    if (typeof tag !== "string" || tag.length === 0) {
      if (required) errors.push(`${path}: outbound reference must be a non-empty string`);
      return;
    }
    if (!hasOutbound(tag)) errors.push(`${path}: references unknown outbound "${tag}"`);
  };

  for (const req of SINGBOX_REQUIRED_OUTBOUNDS) {
    checks++;
    const ob = outbounds.get(req.tag);
    if (!ob) {
      errors.push(`outbounds: missing required outbound "${req.tag}" (${req.type})`);
      continue;
    }
    if (ob.type !== req.type) errors.push(`outbounds.${req.tag}: expected type "${req.type}", got ${JSON.stringify(ob.type)}`);
  }

  // Selector / urltest references.
  for (const [tag, ob] of outbounds) {
    if (ob.type === "selector" || ob.type === "urltest") {
      checks++;
      const list = asStringArray(ob.outbounds);
      if (list.length === 0) errors.push(`outbounds.${tag}: must reference at least one outbound`);
      for (const member of list) refOutbound(member, `outbounds.${tag}.outbounds`);
      if (ob.type === "selector") {
        checks++;
        if (typeof ob.default !== "string" || !list.includes(ob.default)) {
          errors.push(`outbounds.${tag}.default: must be one of selector outbounds`);
        }
      }
    }
  }

  const primaryAuto = outbounds.get("primary-auto-out");
  if (primaryAuto) {
    checkIncludes(primaryAuto.outbounds, "warp-amnezia-out", "outbounds.primary-auto-out.outbounds");
    checkIncludes(primaryAuto.outbounds, "cf-worker-vless-out", "outbounds.primary-auto-out.outbounds");
  }

  const telegramOut = outbounds.get("telegram-out");
  if (telegramOut) checkIncludes(telegramOut.outbounds, "warp-amnezia-out", "outbounds.telegram-out.outbounds");

  const claudeOut = outbounds.get("claude-out");
  if (claudeOut) {
    const members = asStringArray(claudeOut.outbounds);
    checks++;
    if (!members.includes("ai-leak-guard-block")) {
      errors.push('outbounds.claude-out.outbounds: must include "ai-leak-guard-block" (fail-closed AI Guard)');
    }
    checks++;
    if (members.includes("direct-out") || members.includes("primary-auto-out") || members.includes("telegram-out")) {
      errors.push("outbounds.claude-out.outbounds: direct/auto fallback is forbidden for Claude (AI Geo-Leak Guard)");
    }
    checks++;
    if (typeof claudeOut.default === "string" && (claudeOut.default === "direct-out" || claudeOut.default === "ai-leak-guard-block")) {
      errors.push("outbounds.claude-out.default: must be a trusted proxy channel, not direct/block");
    }
  }

  const aiGeneralOut = outbounds.get("ai-general-out");
  if (aiGeneralOut) {
    checkIncludes(aiGeneralOut.outbounds, "ai-leak-guard-block", "outbounds.ai-general-out.outbounds");
  }

  const youtubeOut = outbounds.get("youtube-out");
  if (youtubeOut) {
    const members = asStringArray(youtubeOut.outbounds);
    checks++;
    if (members.length === 0) errors.push("outbounds.youtube-out.outbounds: must not be empty");
    for (const member of members) {
      checks++;
      if (member !== "warp-amnezia-out" && member !== "direct-out") {
        errors.push(`outbounds.youtube-out.outbounds: "${member}" is forbidden — YouTube must only use warp-amnezia-out or direct-out (never Cloudflare Worker)`);
      }
    }
    checks++;
    if (typeof youtubeOut.default === "string" && youtubeOut.default !== "warp-amnezia-out" && youtubeOut.default !== "direct-out") {
      errors.push("outbounds.youtube-out.default: must be warp-amnezia-out or direct-out");
    }
  }

  // --- WARP / AmneziaWG ---
  const warp = outbounds.get("warp-amnezia-out");
  if (warp) {
    checkSecret(warp.server, "outbounds.warp-amnezia-out.server");
    checks++;
    if (typeof warp.server_port !== "number" || !Number.isInteger(warp.server_port) || warp.server_port < 1 || warp.server_port > 65535) {
      errors.push("outbounds.warp-amnezia-out.server_port: must be an integer port 1..65535");
    }
    const localAddr = asStringArray(warp.local_address);
    checkIncludes(localAddr, "172.16.0.2/32", "outbounds.warp-amnezia-out.local_address");
    checks++;
    if (!localAddr.some((a) => a.includes(":") || (allowPlaceholders && hasPlaceholder(a)))) {
      errors.push("outbounds.warp-amnezia-out.local_address: must include an IPv6 address");
    }
    checkSecret(warp.private_key, "outbounds.warp-amnezia-out.private_key");
    checkEq(warp.peer_public_key, WARP_PEER_PUBLIC_KEY, "outbounds.warp-amnezia-out.peer_public_key");
    checks++;
    if (!Array.isArray(warp.reserved) || warp.reserved.length !== 3 || !warp.reserved.every((b) => typeof b === "number" && Number.isInteger(b) && b >= 0 && b <= 255)) {
      errors.push("outbounds.warp-amnezia-out.reserved: must be 3 bytes (integers 0..255)");
    }
    checkEq(warp.mtu, 1280, "outbounds.warp-amnezia-out.mtu");
    checks++;
    const jc = warp.jc;
    if (typeof jc !== "number" || !Number.isInteger(jc) || jc < 3 || jc > 6) {
      errors.push("outbounds.warp-amnezia-out.jc: must be an integer 3..6");
    }
    checks++;
    const jmin = warp.jmin;
    const jmax = warp.jmax;
    if (typeof jmin !== "number" || !Number.isInteger(jmin) || jmin < 40 || jmin > 60) {
      errors.push("outbounds.warp-amnezia-out.jmin: must be an integer 40..60");
    }
    if (typeof jmax !== "number" || !Number.isInteger(jmax) || jmax < 80 || jmax > 120) {
      errors.push("outbounds.warp-amnezia-out.jmax: must be an integer 80..120");
    }
    if (typeof jmin === "number" && typeof jmax === "number" && jmin >= jmax) {
      errors.push("outbounds.warp-amnezia-out: jmin must be less than jmax");
    }
    checkEq(warp.s1, 0, "outbounds.warp-amnezia-out.s1");
    checkEq(warp.s2, 0, "outbounds.warp-amnezia-out.s2");
    checkEq(warp.h1, 1, "outbounds.warp-amnezia-out.h1");
    checkEq(warp.h2, 2, "outbounds.warp-amnezia-out.h2");
    checkEq(warp.h3, 3, "outbounds.warp-amnezia-out.h3");
    checkEq(warp.h4, 4, "outbounds.warp-amnezia-out.h4");
  }

  // --- VLESS / WS / TLS ---
  const vless = outbounds.get("cf-worker-vless-out");
  if (vless) {
    checkSecret(vless.server, "outbounds.cf-worker-vless-out.server");
    checkEq(vless.server_port, 443, "outbounds.cf-worker-vless-out.server_port");
    checkSecret(vless.uuid, "outbounds.cf-worker-vless-out.uuid");
    const tls = isObject(vless.tls) ? vless.tls : {};
    checkEq(tls.enabled, true, "outbounds.cf-worker-vless-out.tls.enabled");
    checkSecret(tls.server_name, "outbounds.cf-worker-vless-out.tls.server_name");
    const utls = isObject(tls.utls) ? tls.utls : {};
    checkEq(utls.enabled, true, "outbounds.cf-worker-vless-out.tls.utls.enabled");
    checkEq(utls.fingerprint, "chrome", "outbounds.cf-worker-vless-out.tls.utls.fingerprint");
    const transport = isObject(vless.transport) ? vless.transport : {};
    checkEq(transport.type, "ws", "outbounds.cf-worker-vless-out.transport.type");
    checks++;
    const path = typeof transport.path === "string" ? transport.path : "";
    if (!path.includes("ed=2048") || !path.includes("proxyip=")) {
      errors.push('outbounds.cf-worker-vless-out.transport.path: must include "ed=2048" and "proxyip=<CLEAN_PROXY_IP>:443"');
    }
    checkEq(transport.max_early_data, 2048, "outbounds.cf-worker-vless-out.transport.max_early_data");
    checkEq(transport.early_data_header_name, "Sec-WebSocket-Protocol", "outbounds.cf-worker-vless-out.transport.early_data_header_name");
    const headers = isObject(transport.headers) ? transport.headers : {};
    checkSecret(headers.Host, "outbounds.cf-worker-vless-out.transport.headers.Host");
  }

  // --- DNS ---
  const dns = isObject(cfg.dns) ? cfg.dns : {};
  const dnsServersRaw = asArray(dns.servers);
  const dnsServers = new Map<string, JsonObject>();
  for (const srv of dnsServersRaw) {
    checks++;
    if (!isObject(srv) || typeof srv.tag !== "string" || srv.tag.length === 0) {
      errors.push("dns.servers: every entry must have a non-empty tag");
      continue;
    }
    if (dnsServers.has(srv.tag)) errors.push(`dns.servers: duplicate tag "${srv.tag}"`);
    dnsServers.set(srv.tag, srv);
  }
  for (const srv of dnsServers.values()) {
    if (typeof srv.detour === "string") refOutbound(srv.detour, `dns.servers.${srv.tag}.detour`);
    if (typeof srv.address_resolver === "string" && !dnsServers.has(srv.address_resolver)) {
      errors.push(`dns.servers.${srv.tag}.address_resolver: unknown DNS server "${srv.address_resolver}"`);
    }
  }

  const requireDnsServer = (tag: string): JsonObject | undefined => {
    checks++;
    const srv = dnsServers.get(tag);
    if (!srv) errors.push(`dns.servers: missing required server "${tag}"`);
    return srv;
  };

  const dnsProxy = requireDnsServer("dns-proxy");
  if (dnsProxy) {
    checkEq(dnsProxy.address, "https://1.1.1.1/dns-query", "dns.servers.dns-proxy.address");
    checkEq(dnsProxy.detour, "primary-auto-out", "dns.servers.dns-proxy.detour");
    checkEq(dnsProxy.address_resolver, "dns-bootstrap", "dns.servers.dns-proxy.address_resolver");
    checkEq(dnsProxy.strategy, "prefer_ipv4", "dns.servers.dns-proxy.strategy");
  }
  const dnsDirect = requireDnsServer("dns-direct");
  if (dnsDirect) {
    checkEq(dnsDirect.address, "https://77.88.8.8/dns-query", "dns.servers.dns-direct.address");
    checkEq(dnsDirect.detour, "direct-out", "dns.servers.dns-direct.detour");
  }
  const dnsBootstrap = requireDnsServer("dns-bootstrap");
  if (dnsBootstrap) {
    checkEq(dnsBootstrap.address, "77.88.8.8", "dns.servers.dns-bootstrap.address");
    checkEq(dnsBootstrap.detour, "direct-out", "dns.servers.dns-bootstrap.detour");
  }
  const dnsBlock = requireDnsServer("dns-block");
  if (dnsBlock) checkEq(dnsBlock.address, "rcode://success", "dns.servers.dns-block.address");
  const dnsSmart = requireDnsServer("dns-smart-ai");
  if (dnsSmart) {
    checks++;
    const addr = typeof dnsSmart.address === "string" ? dnsSmart.address : "";
    if (!addr.startsWith("https://") || !addr.endsWith("/dns-query")) {
      errors.push('dns.servers.dns-smart-ai.address: must be a DoH URL "https://<SMART_DNS_DOH_HOST>/dns-query"');
    }
    checkEq(dnsSmart.detour, "direct-out", "dns.servers.dns-smart-ai.detour");
  }

  checkEq(dns.final, "dns-direct", "dns.final");
  checkEq(dns.independent_cache, true, "dns.independent_cache");

  const dnsRules = asArray(dns.rules).filter(isObject);
  const dnsRuleByServer = (server: string): JsonObject[] => dnsRules.filter((r) => r.server === server);

  // Bootstrap rule.
  checks++;
  if (!dnsRules.some((r) => r.outbound === "any" && r.server === "dns-bootstrap")) {
    errors.push('dns.rules: missing bootstrap rule { outbound: "any", server: "dns-bootstrap" }');
  }
  // Ads block rule.
  checks++;
  const adsDns = dnsRules.find((r) => r.server === "dns-block");
  if (!adsDns) {
    errors.push('dns.rules: missing Data Saver rule with server "dns-block"');
  } else {
    checkIncludes(adsDns.rule_set, "rs-ads-block", "dns.rules[dns-block].rule_set");
    checkEq(adsDns.disable_cache, true, "dns.rules[dns-block].disable_cache");
  }
  // Direct TLD rule.
  const directDnsSuffixes = new Set<string>();
  for (const r of dnsRuleByServer("dns-direct")) {
    for (const s of asStringArray(r.domain_suffix)) directDnsSuffixes.add(s.toLowerCase());
  }
  for (const tld of DIRECT_TLDS) {
    checks++;
    if (!directDnsSuffixes.has(tld)) errors.push(`dns.rules: ${tld} must resolve via dns-direct`);
  }
  // AI/Telegram/YouTube domains resolve via dns-proxy.
  const proxyDnsSuffixes = new Set<string>();
  for (const r of dnsRuleByServer("dns-proxy")) {
    for (const s of asStringArray(r.domain_suffix)) proxyDnsSuffixes.add(s.toLowerCase());
  }
  for (const domain of [...CLAUDE_DOMAINS, ...OPENAI_DOMAINS, ...GOOGLE_AI_DOMAINS, ...TELEGRAM_DOMAINS, ...YOUTUBE_DOMAINS]) {
    checks++;
    if (!proxyDnsSuffixes.has(domain)) errors.push(`dns.rules: ${domain} must resolve via dns-proxy`);
  }

  // --- Experimental ---
  const experimental = isObject(cfg.experimental) ? cfg.experimental : {};
  const cacheFile = isObject(experimental.cache_file) ? experimental.cache_file : undefined;
  if (cacheFile) {
    checkEq(cacheFile.enabled, true, "experimental.cache_file.enabled");
    checkEq(cacheFile.store_fakeip, false, "experimental.cache_file.store_fakeip");
  } else {
    warnings.push("experimental.cache_file: missing (reference has cache_file enabled, store_fakeip=false)");
  }
  const clashApi = isObject(experimental.clash_api) ? experimental.clash_api : undefined;
  if (!clashApi) {
    errors.push("experimental.clash_api: missing (required for Live Domain Sniffer / outbound switching)");
  } else {
    checkEq(clashApi.external_controller, "127.0.0.1:9090", "experimental.clash_api.external_controller");
    checkSecret(clashApi.secret, "experimental.clash_api.secret");
  }

  // --- Inbounds ---
  const inbounds = asArray(cfg.inbounds).filter(isObject);
  const tun = inbounds.find((i) => i.type === "tun");
  checks++;
  if (!tun) {
    errors.push("inbounds: missing tun inbound");
  } else {
    checkEq(tun.interface_name, "RoadShield-TUN", "inbounds.tun.interface_name");
    checkEq(tun.auto_route, true, "inbounds.tun.auto_route");
    checkEq(tun.strict_route, true, "inbounds.tun.strict_route");
    checkEq(tun.stack, "mixed", "inbounds.tun.stack");
    checkIncludes(tun.address, "172.19.0.1/30", "inbounds.tun.address");
  }
  const mixed = inbounds.find((i) => i.type === "mixed");
  checks++;
  if (!mixed) {
    errors.push("inbounds: missing mixed LAN inbound (0.0.0.0:10808 with auth)");
  } else {
    checkEq(mixed.listen, "0.0.0.0", "inbounds.mixed.listen");
    checkEq(mixed.listen_port, 10808, "inbounds.mixed.listen_port");
    checkEq(mixed.set_system_proxy, false, "inbounds.mixed.set_system_proxy");
    const users = asArray(mixed.users).filter(isObject);
    checks++;
    if (users.length === 0) {
      errors.push("inbounds.mixed.users: at least one username/password user is required");
    } else {
      for (const user of users) {
        checkSecret(user.username, "inbounds.mixed.users[].username");
        checkSecret(user.password, "inbounds.mixed.users[].password");
      }
    }
  }

  // --- Route ---
  const route = isObject(cfg.route) ? cfg.route : {};
  checkEq(route.auto_detect_interface, true, "route.auto_detect_interface");
  refOutbound(route.final, "route.final");

  const routeRuleSets = asArray(route.rule_set).filter(isObject);
  const ruleSetTags = new Set<string>();
  for (const rs of routeRuleSets) {
    checks++;
    const tag = typeof rs.tag === "string" ? rs.tag : "";
    if (!tag) {
      errors.push("route.rule_set: entry without tag");
      continue;
    }
    if (ruleSetTags.has(tag)) errors.push(`route.rule_set: duplicate tag "${tag}"`);
    ruleSetTags.add(tag);
    checkEq(rs.type, "local", `route.rule_set.${tag}.type`);
    checkEq(rs.format, "binary", `route.rule_set.${tag}.format`);
    checks++;
    const p = typeof rs.path === "string" ? rs.path : "";
    if (!p.endsWith(".srs")) errors.push(`route.rule_set.${tag}.path: must point to a bundled .srs file`);
  }
  const usedRuleSets = new Set<string>();
  const usedRuleSetsForRoute = new Set<string>();

  const rulesRaw = asArray(route.rules);
  let sawSniff = false;
  let sawHijackDns = false;
  let sawPrivateDirect = false;
  let sawAdsReject = false;
  const outboundDomains = new Map<string, Set<string>>();
  const outboundCidrs = new Map<string, Set<string>>();
  const directRouteSuffixes = new Set<string>();

  const addTo = (map: Map<string, Set<string>>, key: string, values: string[]): void => {
    if (!map.has(key)) map.set(key, new Set());
    const set = map.get(key)!;
    for (const v of values) set.add(v);
  };

  const checkRule = (rule: JsonObject, effectiveOutbound: string | null): void => {
    if (typeof rule.outbound === "string") refOutbound(rule.outbound, "route.rules[].outbound");
    const isLogical = rule.type === "logical";
    if (isLogical) {
      checks++;
      if (rule.mode !== "or") errors.push(`route.rules: logical rule mode must be "or", got ${JSON.stringify(rule.mode)}`);
      checks++;
      if (!Array.isArray(rule.rules) || (rule.rules as unknown[]).length === 0) {
        errors.push("route.rules: logical rule must have a non-empty nested rules array");
      }
      if (matcherFamilies(rule).length > 0) {
        errors.push("route.rules: logical rule must keep matchers inside nested rules, not at logical level");
      }
    } else {
      const families = matcherFamilies(rule);
      checks++;
      if (families.length > 1) {
        errors.push(
          `route.rules: flat rule mixes matcher families [${families.join(", ")}] — use {"type":"logical","mode":"or","rules":[...]}`,
        );
      }
    }
    for (const rs of asStringArray(rule.rule_set)) {
      usedRuleSets.add(rs);
      if (!isLogical) usedRuleSetsForRoute.add(rs);
      checks++;
      if (!ruleSetTags.has(rs)) errors.push(`route.rules: references unknown rule_set "${rs}"`);
    }
    const effective = effectiveOutbound;
    if (effective) {
      addTo(outboundDomains, effective, asStringArray(rule.domain_suffix).map((d) => d.toLowerCase()));
      addTo(outboundCidrs, effective, asStringArray(rule.ip_cidr).map((c) => c.toLowerCase()));
    }
    if (rule.ip_is_private === true && effective === "direct-out") sawPrivateDirect = true;
    if (rule.action === "reject" && asStringArray(rule.rule_set).includes("rs-ads-block")) sawAdsReject = true;
    if (rule.action === "sniff") sawSniff = true;
    if (rule.protocol === "dns" && rule.action === "hijack-dns") sawHijackDns = true;
    if (effective === "direct-out") {
      for (const s of asStringArray(rule.domain_suffix)) directRouteSuffixes.add(s.toLowerCase());
    }
  };

  walkRouteRules(rulesRaw, null, checkRule);

  if (!sawSniff) errors.push('route.rules: missing { "action": "sniff" }');
  if (!sawHijackDns) errors.push('route.rules: missing { "protocol": "dns", "action": "hijack-dns" }');
  if (!sawPrivateDirect) errors.push('route.rules: missing private networks rule { "ip_is_private": true, "outbound": "direct-out" }');
  if (!sawAdsReject) errors.push('route.rules: missing Data Saver ads reject rule (rule_set rs-ads-block, action reject)');

  for (const tld of DIRECT_TLDS) {
    checks++;
    if (!directRouteSuffixes.has(tld)) errors.push(`route.rules: ${tld} must be routed to direct-out`);
  }

  const requireDomains = (expectedOutbound: string, domains: string[]): void => {
    const set = outboundDomains.get(expectedOutbound) ?? new Set<string>();
    for (const d of domains) {
      checks++;
      if (!set.has(d)) errors.push(`route.rules: ${d} must be routed to ${expectedOutbound}`);
    }
  };
  const requireCidrs = (expectedOutbound: string, cidrs: string[]): void => {
    const set = outboundCidrs.get(expectedOutbound) ?? new Set<string>();
    for (const c of cidrs) {
      checks++;
      if (!set.has(c.toLowerCase())) errors.push(`route.rules: ${c} must be routed to ${expectedOutbound}`);
    }
  };

  requireDomains("claude-out", CLAUDE_DOMAINS);
  requireDomains("telegram-out", TELEGRAM_DOMAINS);
  requireCidrs("telegram-out", TELEGRAM_CIDRS);
  requireDomains("ai-general-out", OPENAI_DOMAINS);
  requireDomains("ai-general-out", GOOGLE_AI_DOMAINS);
  requireDomains("youtube-out", YOUTUBE_DOMAINS);

  // Unused local rule sets: warn (route.rule_set entries should be used).
  for (const tag of ruleSetTags) {
    if (!usedRuleSets.has(tag)) warnings.push(`route.rule_set.${tag}: declared but never referenced`);
  }

  return {
    ok: errors.length === 0,
    source,
    checks,
    errors,
    warnings,
  };
}

export function formatSingbox(report: SingboxReport): string {
  const lines: string[] = [];
  lines.push(
    `[vpn_validate_singbox] ${report.ok ? "PASS" : "FAIL"} — ${report.source} (checks: ${report.checks}, errors: ${report.errors.length}, warnings: ${report.warnings.length})`,
  );
  if (report.errors.length > 0) {
    lines.push("ERRORS:");
    for (const e of report.errors) lines.push(`  - ${e}`);
  }
  if (report.warnings.length > 0) {
    lines.push("WARNINGS:");
    for (const w of report.warnings) lines.push(`  - ${w}`);
  }
  if (report.ok) {
    lines.push("sing-box config matches RoadShield v1.2.1 invariants (outbounds, selectors, YouTube, AI Guard, AmneziaWG, VLESS/WS, DNS, inbounds, routing).");
  }
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// PAC validation
// ---------------------------------------------------------------------------

// Bare replacement values: work both inside quotes ("{{PHONE_IP}}") and standalone.
const PAC_KNOWN_PLACEHOLDERS: Record<string, string> = {
  PHONE_IP: "192.168.43.1",
  PROXY_PORT: "10808",
  FULL_TUNNEL_MODE: "false",
  AI_GEO_LEAK_GUARD: "true",
  YOUTUBE_PROXY_ENABLED: "true",
};

const PAC_REQUIRED_TOKENS = [
  "PHONE_IP",
  "PROXY_PORT",
  "FULL_TUNNEL_MODE",
  "AI_GEO_LEAK_GUARD",
  "YOUTUBE_PROXY_ENABLED",
  "HTTP_AND_SOCKS_STRICT",
  "HTTP_AND_SOCKS_FALLBACK",
  "DIRECT_TLDS",
  "DIRECT_SYSTEM_DOMAINS",
  "CLAUDE_DOMAINS",
  "OPENAI_DOMAINS",
  "GOOGLE_AI_DOMAINS",
  "TELEGRAM_DOMAINS",
  "YOUTUBE_DOMAINS",
  "CUSTOM_PROXY_DOMAINS",
  "TELEGRAM_IPV4_CIDRS",
];

function stripJsComments(source: string): string {
  let out = "";
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";
    if (ch === '"' || ch === "'" || ch === "`") {
      const quote = ch;
      out += ch;
      i++;
      while (i < n) {
        const c = source[i];
        out += c;
        if (c === "\\") {
          if (i + 1 < n) {
            out += source[i + 1];
            i += 2;
            continue;
          }
          i++;
          continue;
        }
        i++;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < n && source[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < n && !(source[i] === "*" && source[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

// Substitute {{NAME}} placeholders only outside JS comments; collect references for linting.
function transformPacPlaceholders(
  source: string,
  values: Record<string, string>,
): { executable: string; references: string[]; unknown: string[] } {
  const references: string[] = [];
  const unknown: string[] = [];
  const replaceChunk = (chunk: string): string =>
    chunk.replace(/\{\{([A-Z0-9_]+)\}\}/g, (full, name: string) => {
      references.push(name);
      if (name in values) return values[name];
      unknown.push(name);
      return full;
    });

  let out = "";
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";
    if (ch === "/" && next === "/") {
      while (i < n && source[i] !== "\n") {
        out += source[i];
        i++;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out += "/*";
      i += 2;
      while (i + 1 < n && !(source[i] === "*" && source[i + 1] === "/")) {
        out += source[i];
        i++;
      }
      if (i + 1 < n) {
        out += "*/";
        i += 2;
      }
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      const quote = ch;
      let j = i + 1;
      let buf = ch;
      while (j < n) {
        const c = source[j];
        if (c === "\\" && j + 1 < n) {
          buf += c + source[j + 1];
          j += 2;
          continue;
        }
        buf += c;
        j++;
        if (c === quote) break;
      }
      out += replaceChunk(buf);
      i = j;
      continue;
    }
    let j = i;
    while (
      j < n &&
      source[j] !== '"' &&
      source[j] !== "'" &&
      source[j] !== "`" &&
      !(source[j] === "/" && (source[j + 1] === "/" || source[j + 1] === "*"))
    ) {
      j++;
    }
    out += replaceChunk(source.slice(i, j));
    i = j;
  }
  return { executable: out, references, unknown };
}

function buildPacPrelude(): string {
  return `
function dnsDomainIs(host, domain) {
  return host.length >= domain.length && host.substring(host.length - domain.length) === domain;
}
function isPlainHostName(host) {
  return host.indexOf(".") === -1;
}
function __rsIPv4ToInt(ip) {
  var p = String(ip).split(".");
  if (p.length !== 4) return null;
  var n = 0;
  for (var i = 0; i < 4; i++) {
    if (!/^[0-9]{1,3}$/.test(p[i])) return null;
    var o = Number(p[i]);
    if (o < 0 || o > 255) return null;
    n = n * 256 + o;
  }
  return n;
}
function isInNet(ip, pattern, mask) {
  var a = __rsIPv4ToInt(ip);
  var b = __rsIPv4ToInt(pattern);
  var c = __rsIPv4ToInt(mask);
  if (a === null || b === null || c === null) return false;
  return ((a & c) >>> 0) === ((b & c) >>> 0);
}
function shExpMatch(str, shexp) {
  var re = new RegExp("^" + String(shexp).replace(/[.+^$(){}|\\\\[\\\\]\\\\]/g, "\\\\$&").replace(/\\\\*/g, ".*").replace(/\\\\?/g, ".") + "$");
  return re.test(String(str));
}
`;
}

interface PacFlags {
  full: boolean;
  guard: boolean;
  youtube: boolean;
  custom: string[];
}

interface PacCase {
  name: string;
  host: string;
  flags: PacFlags;
  expected: "strict" | "fallback" | "direct";
}

const DEFAULT_PAC_FLAGS: PacFlags = { full: false, guard: true, youtube: true, custom: [] };

export async function checkPac(input: {
  content?: string;
  path?: string;
  root?: string;
  allowPlaceholders?: boolean;
}): Promise<PacReport> {
  const root = input.root ?? process.cwd();
  const errors: string[] = [];
  const warnings: string[] = [];
  const cases: PacCaseResult[] = [];
  let source = "inline";
  let raw: string;

  if (typeof input.content === "string" && input.content.trim().length > 0) {
    raw = input.content;
  } else {
    const relPath = input.path ?? "docs/reference/roadshield-v1.2.1-proxy.pac";
    source = relPath;
    try {
      raw = await readFile(join(root, relPath), "utf8");
    } catch (err) {
      return {
        ok: false,
        source: relPath,
        errors: [`cannot read file: ${err instanceof Error ? err.message : String(err)}`],
        warnings: [],
        cases: [],
        strictProxy: "",
        fallbackProxy: "",
      };
    }
  }

  // Placeholder handling: template scripts are substituted with test values before execution.
  // Placeholders inside comments (e.g. documentation header) are ignored.
  const allowPlaceholders = input.allowPlaceholders === true;
  const transformed = transformPacPlaceholders(raw, PAC_KNOWN_PLACEHOLDERS);
  const executable = transformed.executable;
  const unknownPlaceholders = new Set(transformed.unknown);
  const placeholderCount = transformed.references.length;
  if (unknownPlaceholders.size > 0) {
    errors.push(`unknown placeholder(s): ${[...unknownPlaceholders].map((n) => "{{" + n + "}}").join(", ")}`);
  }
  if (placeholderCount > 0) {
    if (allowPlaceholders) {
      warnings.push(`${placeholderCount} placeholder(s) present — allowed for template mode; substituted with test values`);
    } else {
      errors.push(`${placeholderCount} unfilled {{...}} placeholder(s) in PAC output`);
    }
  }

  // Static lint on comment-stripped source.
  const stripped = stripJsComments(raw);
  if (/\bdnsResolve(?:Ex)?\s*\(/.test(stripped)) {
    errors.push("dnsResolve() call is forbidden in PAC (DNS leak prevention)");
  }
  if (!/function\s+FindProxyForURL\s*\(/.test(stripped)) {
    errors.push("function FindProxyForURL(url, host) is missing");
  }
  for (const token of PAC_REQUIRED_TOKENS) {
    const re = new RegExp("\\b" + token + "\\b");
    if (!re.test(stripped)) errors.push(`required PAC identifier "${token}" is missing`);
  }

  if (unknownPlaceholders.size > 0) {
    return { ok: false, source, errors, warnings, cases, strictProxy: "", fallbackProxy: "" };
  }

  // Execute in an isolated node:vm context (no dnsResolve available).
  const context = vm.createContext({});
  let strictProxy = "";
  let fallbackProxy = "";
  try {
    vm.runInContext(buildPacPrelude() + "\n" + executable, context, { timeout: 2000 });
    const meta = vm.runInContext(
      "({ strict: String(HTTP_AND_SOCKS_STRICT), fallback: String(HTTP_AND_SOCKS_FALLBACK), phoneIp: String(PHONE_IP), proxyPort: String(PROXY_PORT) })",
      context,
    ) as { strict: string; fallback: string; phoneIp: string; proxyPort: string };
    strictProxy = meta.strict;
    fallbackProxy = meta.fallback;
    const expectedStrict = `PROXY ${meta.phoneIp}:${meta.proxyPort}; SOCKS5 ${meta.phoneIp}:${meta.proxyPort}`;
    if (strictProxy !== expectedStrict) {
      errors.push(`HTTP_AND_SOCKS_STRICT must be "${expectedStrict}", got "${strictProxy}"`);
    }
    if (/DIRECT/i.test(strictProxy)) {
      errors.push("HTTP_AND_SOCKS_STRICT must not contain DIRECT");
    }
    if (fallbackProxy !== `${strictProxy}; DIRECT`) {
      errors.push(`HTTP_AND_SOCKS_FALLBACK must equal "${strictProxy}; DIRECT", got "${fallbackProxy}"`);
    }
  } catch (err) {
    errors.push(`PAC execution failed: ${err instanceof Error ? err.message : String(err)}`);
    return { ok: false, source, errors, warnings, cases, strictProxy, fallbackProxy };
  }

  // Behavioral matrix.
  const smart = DEFAULT_PAC_FLAGS;
  const full: PacFlags = { full: true, guard: true, youtube: true, custom: [] };
  const noYoutube: PacFlags = { full: false, guard: true, youtube: false, custom: [] };
  const noGuard: PacFlags = { full: false, guard: false, youtube: true, custom: [] };
  const custom: PacFlags = { full: false, guard: true, youtube: true, custom: ["custom.example.org"] };
  const fullNoYoutube: PacFlags = { full: true, guard: true, youtube: false, custom: [] };

  const matrix: PacCase[] = [
    // AI fail-closed (strict, no DIRECT).
    { name: "AI: claude.ai", host: "claude.ai", flags: smart, expected: "strict" },
    { name: "AI: api.anthropic.com", host: "api.anthropic.com", flags: smart, expected: "strict" },
    { name: "AI: claude.com", host: "claude.com", flags: smart, expected: "strict" },
    { name: "AI: chatgpt.com", host: "chatgpt.com", flags: smart, expected: "strict" },
    { name: "AI: api.openai.com", host: "api.openai.com", flags: smart, expected: "strict" },
    { name: "AI: gemini.google.com", host: "gemini.google.com", flags: smart, expected: "strict" },
    { name: "AI: generativelanguage.googleapis.com", host: "generativelanguage.googleapis.com", flags: smart, expected: "strict" },
    { name: "AI: antigravity.google", host: "antigravity.google", flags: smart, expected: "strict" },
    { name: "AI: notebooklm.google.com", host: "notebooklm.google.com", flags: smart, expected: "strict" },
    { name: "AI: flow.google", host: "flow.google", flags: smart, expected: "strict" },
    { name: "AI: labs.google", host: "labs.google", flags: smart, expected: "strict" },
    { name: "AI: uppercase + trailing dot", host: "Claude.AI.", flags: smart, expected: "strict" },
    // Telegram strict (domains + IPv4 CIDRs).
    { name: "Telegram: telegram.org", host: "telegram.org", flags: smart, expected: "strict" },
    { name: "Telegram: web.telegram.org", host: "web.telegram.org", flags: smart, expected: "strict" },
    { name: "Telegram: t.me", host: "t.me", flags: smart, expected: "strict" },
    { name: "Telegram: tdesktop.com", host: "tdesktop.com", flags: smart, expected: "strict" },
    { name: "Telegram IP: 149.154.167.50", host: "149.154.167.50", flags: smart, expected: "strict" },
    { name: "Telegram IP: 91.108.4.10", host: "91.108.4.10", flags: smart, expected: "strict" },
    { name: "Telegram IP: 91.108.56.200", host: "91.108.56.200", flags: smart, expected: "strict" },
    // Direct: Russian/Belarusian TLDs, local TLDs, Windows Update.
    { name: "Direct TLD: yandex.ru", host: "yandex.ru", flags: smart, expected: "direct" },
    { name: "Direct TLD: example.xn--p1ai", host: "example.xn--p1ai", flags: smart, expected: "direct" },
    { name: "Direct TLD: site.su", host: "site.su", flags: smart, expected: "direct" },
    { name: "Direct TLD: site.by", host: "site.by", flags: smart, expected: "direct" },
    { name: "Direct local: printer.local", host: "printer.local", flags: smart, expected: "direct" },
    { name: "Direct local: nas.lan", host: "nas.lan", flags: smart, expected: "direct" },
    { name: "Direct Windows Update: windowsupdate.com", host: "windowsupdate.com", flags: smart, expected: "direct" },
    { name: "Direct Windows Update: update.microsoft.com", host: "update.microsoft.com", flags: smart, expected: "direct" },
    { name: "Direct Windows Update: download.windowsupdate.com", host: "download.windowsupdate.com", flags: smart, expected: "direct" },
    { name: "Direct Windows Update: msftconnecttest.com", host: "msftconnecttest.com", flags: smart, expected: "direct" },
    // Direct: local/private addresses.
    { name: "Local: localhost", host: "localhost", flags: smart, expected: "direct" },
    { name: "Local: phone IP", host: "192.168.43.1", flags: smart, expected: "direct" },
    { name: "Private IP: 10.0.0.5", host: "10.0.0.5", flags: smart, expected: "direct" },
    { name: "Private IP: 172.16.0.1", host: "172.16.0.1", flags: smart, expected: "direct" },
    { name: "Private IP: 172.31.255.1", host: "172.31.255.1", flags: smart, expected: "direct" },
    { name: "Private IP: 192.168.1.10", host: "192.168.1.10", flags: smart, expected: "direct" },
    { name: "Private IP: 127.0.0.1", host: "127.0.0.1", flags: smart, expected: "direct" },
    { name: "Private IP: 169.254.1.1", host: "169.254.1.1", flags: smart, expected: "direct" },
    // Smart mode fallback: everything else is DIRECT.
    { name: "Smart: example.com", host: "example.com", flags: smart, expected: "direct" },
    { name: "Smart: www.google.com", host: "www.google.com", flags: smart, expected: "direct" },
    { name: "Smart: lh3.googleusercontent.com", host: "lh3.googleusercontent.com", flags: smart, expected: "direct" },
    { name: "Smart: storage.googleapis.com", host: "storage.googleapis.com", flags: smart, expected: "direct" },
    // YouTube optional group.
    { name: "YouTube: www.youtube.com", host: "www.youtube.com", flags: smart, expected: "fallback" },
    { name: "YouTube: youtu.be", host: "youtu.be", flags: smart, expected: "fallback" },
    { name: "YouTube: rr1---sn.googlevideo.com", host: "rr1---sn.googlevideo.com", flags: smart, expected: "fallback" },
    { name: "YouTube: ytimg.com", host: "i.ytimg.com", flags: smart, expected: "fallback" },
    // Custom user domains.
    { name: "Custom domain: custom.example.org", host: "custom.example.org", flags: custom, expected: "strict" },
    { name: "Custom domain: sub.custom.example.org", host: "sub.custom.example.org", flags: custom, expected: "strict" },
    { name: "No custom list: custom.example.org", host: "custom.example.org", flags: smart, expected: "direct" },
    // Full tunnel mode.
    { name: "Full: example.com", host: "example.com", flags: full, expected: "fallback" },
    { name: "Full: public IP 8.8.8.8", host: "8.8.8.8", flags: full, expected: "fallback" },
    { name: "Full: AI stays strict", host: "claude.ai", flags: full, expected: "strict" },
    { name: "Full: Telegram stays strict", host: "telegram.org", flags: full, expected: "strict" },
    { name: "Full: Telegram IP stays strict", host: "149.154.167.50", flags: full, expected: "strict" },
    { name: "Full: .ru stays DIRECT", host: "yandex.ru", flags: full, expected: "direct" },
    { name: "Full: Windows Update stays DIRECT", host: "windowsupdate.com", flags: full, expected: "direct" },
    { name: "Full: private IP stays DIRECT", host: "10.0.0.5", flags: full, expected: "direct" },
    // YouTube disabled.
    { name: "YouTube disabled: www.youtube.com", host: "www.youtube.com", flags: noYoutube, expected: "direct" },
    { name: "YouTube disabled + Full: www.youtube.com", host: "www.youtube.com", flags: fullNoYoutube, expected: "fallback" },
    // AI Geo-Leak Guard disabled (explicit user setting): fallback with DIRECT is expected.
    { name: "Guard off: claude.ai", host: "claude.ai", flags: noGuard, expected: "fallback" },
    { name: "Guard off: telegram.org", host: "telegram.org", flags: noGuard, expected: "fallback" },
    { name: "Guard off: yandex.ru stays DIRECT", host: "yandex.ru", flags: noGuard, expected: "direct" },
  ];

  // Execute the whole matrix in a single vm call (one watchdog timeout instead of hundreds of short-lived ones).
  const matrixPayload = matrix.map((tc) => ({
    name: tc.name,
    host: tc.host,
    full: tc.flags.full,
    guard: tc.flags.guard,
    youtube: tc.flags.youtube,
    custom: tc.flags.custom,
    expected: tc.expected,
  }));
  const matrixScript =
    "(function(){ var __cases = " +
    JSON.stringify(matrixPayload) +
    "; var __out = []; for (var __i = 0; __i < __cases.length; __i++) { var __tc = __cases[__i]; " +
    "FULL_TUNNEL_MODE = __tc.full; AI_GEO_LEAK_GUARD = __tc.guard; YOUTUBE_PROXY_ENABLED = __tc.youtube; CUSTOM_PROXY_DOMAINS = __tc.custom; " +
    'var __actual; try { __actual = String(FindProxyForURL("https://" + __tc.host + "/", __tc.host)); } catch (__e) { __actual = "ERROR: " + (__e && __e.message ? __e.message : String(__e)); } ' +
    "__out.push(__actual); } return __out; })()";

  let actuals: string[] = [];
  try {
    const rawResults = vm.runInContext(matrixScript, context, { timeout: 5000 });
    actuals = Array.isArray(rawResults) ? rawResults.map((x) => String(x)) : [];
  } catch (err) {
    errors.push(`PAC matrix execution failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  for (let i = 0; i < matrix.length; i++) {
    const tc = matrix[i];
    const actual = actuals[i] ?? "ERROR: no result";
    let pass = false;
    if (tc.expected === "strict") {
      pass = actual === strictProxy && !/DIRECT/i.test(actual);
    } else if (tc.expected === "fallback") {
      pass = actual === fallbackProxy;
    } else {
      pass = actual === "DIRECT";
    }
    cases.push({ name: tc.name, host: tc.host, expected: tc.expected, actual, pass });
    if (!pass) {
      errors.push(`matrix FAIL — ${tc.name} (${tc.host}): expected ${tc.expected}, got "${actual}"`);
    }
  }

  return { ok: errors.length === 0, source, errors, warnings, cases, strictProxy, fallbackProxy };
}

export function formatPac(report: PacReport): string {
  const passed = report.cases.filter((c) => c.pass).length;
  const lines: string[] = [];
  lines.push(
    `[vpn_check_pac] ${report.ok ? "PASS" : "FAIL"} — ${report.source} (cases: ${passed}/${report.cases.length}, errors: ${report.errors.length}, warnings: ${report.warnings.length})`,
  );
  lines.push(`  strict:   ${report.strictProxy || "<not evaluated>"}`);
  lines.push(`  fallback: ${report.fallbackProxy || "<not evaluated>"}`);
  if (report.errors.length > 0) {
    lines.push("ERRORS:");
    for (const e of report.errors) lines.push(`  - ${e}`);
  }
  if (report.warnings.length > 0) {
    lines.push("WARNINGS:");
    for (const w of report.warnings) lines.push(`  - ${w}`);
  }
  if (report.ok) {
    lines.push("PAC has no dnsResolve, fulfills the fail-closed AI/Telegram matrix and bypasses .ru/Windows Update/private networks.");
  }
  return lines.join("\n");
}
