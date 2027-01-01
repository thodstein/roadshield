#!/usr/bin/env node
// Generates app/src/main/kotlin/com/roadshield/app/i18n/EnTranslations.kt from
// docs/i18n/ui-ru.json and docs/i18n/ui-en.json (P1.7 localization RU/EN).
// Static strings become exact map entries; templates with placeholders become anchored regexes.
//
// Usage: node scripts/gen-ui-translations.mjs [--check]
//   --check  verify coverage and that the generated Kotlin file is up to date (no write).

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ruPath = path.join(root, "docs", "i18n", "ui-ru.json");
const enPath = path.join(root, "docs", "i18n", "ui-en.json");
const outPath = path.join(
  root,
  "app",
  "src",
  "main",
  "kotlin",
  "com",
  "roadshield",
  "app",
  "i18n",
  "EnTranslations.kt",
);
const checkOnly = process.argv.includes("--check");

const ruList = JSON.parse(fs.readFileSync(ruPath, "utf8"));
const enMap = JSON.parse(fs.readFileSync(enPath, "utf8"));
if (!Array.isArray(ruList) || ruList.some((s) => typeof s !== "string")) {
  throw new Error("docs/i18n/ui-ru.json must be an array of strings");
}
const missing = ruList.filter((key) => typeof enMap[key] !== "string" || !enMap[key].trim());
const extra = Object.keys(enMap).filter((key) => !ruList.includes(key));
if (missing.length || extra.length) {
  console.error(`translation coverage mismatch: missing=${missing.length} extra=${extra.length}`);
  for (const key of missing.slice(0, 10)) console.error("  missing:", JSON.stringify(key));
  for (const key of extra.slice(0, 10)) console.error("  extra:", JSON.stringify(key));
  process.exit(1);
}

const FORMAT_RE = /%[-+#0 ]*\d*(?:\.\d+)?[sdifxX]/y;

/** Finds `${...}`, `$identifier` and printf-style `%s/%d/%.1f` placeholders with exact spans. */
function findPlaceholders(input) {
  const spans = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (ch === "$" && input[i + 1] === "{") {
      let depth = 1;
      let j = i + 2;
      let quote = null;
      while (j < input.length && depth > 0) {
        const c = input[j];
        if (quote) {
          if (c === "\\") j += 2;
          else {
            if (c === quote) quote = null;
            j += 1;
          }
          continue;
        }
        if (c === "'" || c === '"') {
          quote = c;
          j += 1;
          continue;
        }
        if (c === "{") depth += 1;
        else if (c === "}") depth -= 1;
        j += 1;
      }
      spans.push({ start: i, end: j, kind: "template" });
      i = j;
      continue;
    }
    if (ch === "$" && /[A-Za-z_]/.test(input[i + 1] || "")) {
      let j = i + 2;
      while (j < input.length && /[A-Za-z0-9_]/.test(input[j])) j += 1;
      spans.push({ start: i, end: j, kind: "var" });
      i = j;
      continue;
    }
    if (ch === "%") {
      FORMAT_RE.lastIndex = i;
      const m = FORMAT_RE.exec(input);
      if (m) {
        spans.push({ start: i, end: i + m[0].length, kind: "format" });
        i += m[0].length;
        continue;
      }
    }
    i += 1;
  }
  return spans;
}

const regexEscape = (s) => s.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&");

function buildDynamic(ru, en) {
  const ruSpans = findPlaceholders(ru);
  const enSpans = findPlaceholders(en);
  if (ruSpans.length === 0) return null;
  if (ruSpans.length !== enSpans.length) {
    throw new Error(
      `placeholder count mismatch for ${JSON.stringify(ru)} (${ruSpans.length}) vs ${JSON.stringify(en)} (${enSpans.length})`,
    );
  }
  // Build the anchored regex from the Russian template with capturing groups for placeholders.
  let pattern = "^";
  let cursor = 0;
  ruSpans.forEach((span, idx) => {
    pattern += regexEscape(ru.slice(cursor, span.start));
    const hasTrailingLiteral = ru.slice(span.end).length > 0 || idx < ruSpans.length - 1;
    pattern += hasTrailingLiteral ? "([\\s\\S]+?)" : "([\\s\\S]+)";
    cursor = span.end;
  });
  pattern += regexEscape(ru.slice(cursor)) + "$";

  // Build the Regex replacement string from the English translation. Literal EN placeholders are
  // replaced by $1..$N; literal `$` and `\` are escaped for Regex.replace.
  let replacement = "";
  cursor = 0;
  enSpans.forEach((span, idx) => {
    const literal = en.slice(cursor, span.start).replace(/\\/g, "\\\\").replace(/\$/g, "\\$");
    replacement += literal + "$" + (idx + 1);
    cursor = span.end;
  });
  replacement += en.slice(cursor).replace(/\\/g, "\\\\").replace(/\$/g, "\\$");
  return { pattern, replacement };
}

const exact = [];
const dynamic = [];
for (const ru of ruList) {
  const en = enMap[ru];
  const dyn = buildDynamic(ru, en);
  if (dyn) dynamic.push([ru, dyn.pattern, dyn.replacement]);
  else exact.push([ru, en]);
}

function kotlinString(value) {
  return (
    '"' +
    value
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/\$/g, "\\$")
      .replace(/\n/g, "\\n")
      .replace(/\r/g, "\\r")
      .replace(/\t/g, "\\t") +
    '"'
  );
}

const CHUNK = 180;
const lines = [];
lines.push("package com.roadshield.app.i18n");
lines.push("");
lines.push("// GENERATED by scripts/gen-ui-translations.mjs from docs/i18n/ui-ru.json + ui-en.json.");
lines.push("// Do not edit manually: update the JSON dictionaries and run the generator.");
lines.push("");
lines.push("internal object EnTranslations {");
lines.push("    val exact: Map<String, String> =");
lines.push("        buildMap {");
const chunkCount = Math.ceil(exact.length / CHUNK);
for (let i = 0; i < chunkCount; i += 1) lines.push(`            putAll(chunk${i}())`);
lines.push("        }");
lines.push("");
lines.push("    /** Anchored regex source to Regex.replace replacement for dynamic templates. */");
lines.push("    val dynamic: List<Triple<String, String, String>> =");
lines.push("        listOf(");
for (const [ru, pattern, replacement] of dynamic) {
  lines.push(`            Triple(${kotlinString(ru)}, ${kotlinString(pattern)}, ${kotlinString(replacement)}),`);
}
lines.push("        )");
lines.push("");
for (let i = 0; i < chunkCount; i += 1) {
  lines.push(`    private fun chunk${i}(): Map<String, String> =`);
  lines.push("        mapOf(");
  for (const [ru, en] of exact.slice(i * CHUNK, (i + 1) * CHUNK)) {
    lines.push(`            ${kotlinString(ru)} to ${kotlinString(en)},`);
  }
  lines.push("        )");
  if (i < chunkCount - 1) lines.push("");
}
lines.push("}");
lines.push("");

const output = lines.join("\n");
if (checkOnly) {
  const current = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : "";
  if (current !== output) {
    console.error("EnTranslations.kt is out of date; run node scripts/gen-ui-translations.mjs");
    process.exit(1);
  }
  console.log(`ui translations up to date: exact=${exact.length} dynamic=${dynamic.length}`);
} else {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, output, "utf8");
  console.log(`generated ${outPath}: exact=${exact.length} dynamic=${dynamic.length}`);
}
