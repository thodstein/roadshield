#!/usr/bin/env node
// Runs Detekt + ktlint static analysis for all Android/JVM modules (P1.9).
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const gradlew = process.platform === "win32" ? "gradlew.bat" : "./gradlew";
const result = spawnSync(
  gradlew,
  ["detekt", "ktlintAll", "--no-daemon", "--console=plain"],
  { cwd: root, stdio: "inherit", shell: process.platform === "win32" },
);
process.exit(typeof result.status === "number" ? result.status : 1);
