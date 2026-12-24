#!/usr/bin/env node
const url = process.argv[2];

if (!url) {
  console.error("Usage: node scripts/verify-worker.mjs <https://worker-url>");
  process.exit(2);
}

let parsed;
try {
  parsed = new URL(url);
} catch {
  console.error("Invalid Worker URL");
  process.exit(2);
}
if (parsed.protocol !== "https:") {
  console.error("Worker URL must use https://");
  process.exit(2);
}

const attempts = 4;
let lastError = "";
for (let attempt = 1; attempt <= attempts; attempt += 1) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch(parsed, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
    });
    const body = await response.text();
    if (response.status === 200 && body === "Service status: OK") {
      console.log(`[verify-worker] PASS — HTTP 200, Service status: OK (${parsed.origin}${parsed.pathname})`);
      process.exit(0);
    }
    lastError = `HTTP ${response.status}, unexpected body length ${body.length}`;
  } catch (error) {
    lastError = error instanceof Error ? error.message : String(error);
  } finally {
    clearTimeout(timer);
  }
  if (attempt < attempts) {
    await new Promise((resolve) => setTimeout(resolve, 3000));
  }
}

console.error(`[verify-worker] FAIL — ${lastError}`);
process.exit(1);
