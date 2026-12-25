#!/usr/bin/env node
// Legacy entrypoint kept for docs/workflows compatibility.
// The real guard is the Rust CLI in tools/rs-guard.
import { runGuard } from "./rs-guard-run.mjs";

process.exit(
  runGuard(["check-android-platform-apis", ...process.argv.slice(2)]),
);
