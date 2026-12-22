#!/usr/bin/env node
// RoadShield repository quality gates CLI.
// Uses the same core as the OpenCode vpn-toolkit plugin (tools.vpn.gates).

import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { formatGates, runGates } from "../.opencode/plugins/vpn-toolkit/core.ts";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

const report = await runGates({ root });
console.log(formatGates(report));

if (report.errors.length > 0) {
  process.exitCode = 1;
}
