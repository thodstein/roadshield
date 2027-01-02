#!/usr/bin/env node
// Extracts Russian UI/backend strings from desktop/src (TS/TSX) and desktop Rust sources
// into docs/i18n/desktop-ru.json for translation to desktop-en.json.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outPath = path.join(root, "docs", "i18n", "desktop-ru.json");

function walk(dir, ext, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "target" || entry.name === "node_modules" || entry.name === "gen") continue;
      walk(p, ext, acc);
    } else if (ext.some((e) => p.endsWith(e))) acc.push(p);
  }
  return acc;
}

const files = [
  ...walk(path.join(root, "desktop", "src"), [".ts", ".tsx"]).filter((f) => !f.endsWith("i18n.generated.ts")),
  ...walk(path.join(root, "desktop", "src-tauri", "src"), [".rs"]),
  ...walk(path.join(root, "desktop", "src-tauri", "core-service", "src"), [".rs"]),
];

const set = new Set();
const add = (raw) => {
  const s = raw.replace(/\s+/g, " ").trim();
  if (s.length >= 1 && s.length <= 500 && /[А-Яа-яЁё]/.test(s)) set.add(s);
};

for (const file of files) {
  let src = fs.readFileSync(file, "utf8");
  src = src.replace(/\/\*[\s\S]*?\*\//g, "");
  src = src.replace(/(^|[^:])\/\/.*$/gm, "$1");
  if (file.endsWith(".rs")) {
    const re = /"((?:[^"\\]|\\.)*[А-Яа-яЁё](?:[^"\\]|\\.)*)"/g;
    let m;
    while ((m = re.exec(src))) add(m[1].replace(/\\"/g, '"'));
  } else {
    const re = /(["'`])((?:\\.|(?!\1)[^\\])*?)\1/g;
    let m;
    while ((m = re.exec(src))) add(m[2].replace(/\\n/g, " ").replace(/\\"/g, '"'));
    const jre = />([^<>{}]*[А-Яа-яЁё][^<>{}]*)</g;
    while ((m = jre.exec(src))) add(m[1]);
  }
}

const arr = [...set].sort((a, b) => a.localeCompare(b, "ru"));
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(arr, null, 2) + "\n", "utf8");
console.log(`extracted ${arr.length} strings from ${files.length} files -> ${path.relative(root, outPath)}`);
