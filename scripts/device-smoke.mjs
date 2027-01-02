#!/usr/bin/env node
// RoadShield Android device smoke test.
// Runs against a USB/ADB-connected device that already has RoadShield 3.x installed
// and the VPN connected. Verifies: package version, crash-free run, connected UI,
// listening mixed/PAC ports, PAC contents (no dnsResolve call), mixed-proxy auth (407),
// and (unless --no-web) that Google, AI Studio and api.ipify.org load through the tunnel.
//
// Usage: node scripts/device-smoke.mjs [--serial SERIAL] [--no-web] [--timeout-ms N]

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
};

const PKG = "com.roadshield.app";
const noWeb = flag("--no-web");
const apkPath = opt("--apk", "");
const adbBin =
  process.env.ADB ||
  (process.env.LOCALAPPDATA && fs.existsSync(path.join(process.env.LOCALAPPDATA, "Android", "Sdk", "platform-tools", "adb.exe"))
    ? path.join(process.env.LOCALAPPDATA, "Android", "Sdk", "platform-tools", "adb.exe")
    : "adb");

const results = [];
const record = (name, ok, detail) => {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " — " + detail : ""}`);
};

function adbRaw(serial, ...adbArgs) {
  return execFileSync(adbBin, ["-s", serial, ...adbArgs], { encoding: "utf8", timeout: 30000, stdio: ["ignore", "pipe", "pipe"] });
}

function sh(serial, command) {
  try {
    return adbRaw(serial, "shell", command);
  } catch (err) {
    return (err.stdout || "") + (err.stderr || "");
  }
}

function findSerial() {
  const requested = opt("--serial", process.env.ANDROID_SERIAL || "");
  const out = execFileSync(adbBin, ["devices"], { encoding: "utf8" });
  const devices = out
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => /\sdevice$/.test(line))
    .map((line) => line.split(/\s+/)[0]);
  if (requested) return devices.includes(requested) ? requested : null;
  return devices[0] || null;
}

function crashBaseline(serial) {
  const out = sh(serial, "logcat -d -b crash");
  return out.split(/\r?\n/).filter((line) => line.includes(PKG)).length;
}

function dumpUi(serial) {
  const remote = "/sdcard/roadshield-smoke.xml";
  sh(serial, `uiautomator dump ${remote}`);
  const local = path.join(os.tmpdir(), `roadshield-smoke-${process.pid}.xml`);
  try {
    adbRaw(serial, "pull", remote, local);
    return fs.readFileSync(local, "utf8");
  } catch {
    return "";
  } finally {
    try {
      fs.unlinkSync(local);
    } catch {
      /* ignore */
    }
  }
}

function uiTexts(xml) {
  return [...xml.matchAll(/text="([^"]*)"/g)].map((m) => m[1].replace(/&#(\d+);/g, (_, d) => String.fromCharCode(+d))).filter(Boolean);
}

function findTapTarget(xml, labels) {
  for (const label of labels) {
    const re = new RegExp(`<node[^>]*?text="${label}"[^>]*?bounds="\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]"`);
    const m = xml.match(re);
    if (m) return { x: Math.round((Number(m[1]) + Number(m[3])) / 2), y: Math.round((Number(m[2]) + Number(m[4])) / 2) };
    const re2 = new RegExp(`<node[^>]*?bounds="\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]"[^>]*?text="${label}"`);
    const m2 = xml.match(re2);
    if (m2) return { x: Math.round((Number(m2[1]) + Number(m2[3])) / 2), y: Math.round((Number(m2[2]) + Number(m2[4])) / 2) };
  }
  return null;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function ensureConnected(serial) {
  let xml = dumpUi(serial);
  let texts = uiTexts(xml);
  const isConnected = () => texts.some((t) => /Защищено|Проверено|VPN работает/.test(t));
  if (isConnected()) return true;
  sh(serial, `am start -n ${PKG}/.MainActivity`);
  await sleep(2000);
  for (let attempt = 0; attempt < 20; attempt++) {
    xml = dumpUi(serial);
    texts = uiTexts(xml);
    if (isConnected()) return true;
    const ok = findTapTarget(xml, ["OK"]);
    if (ok) {
      sh(serial, `input tap ${ok.x} ${ok.y}`);
      await sleep(600);
      continue;
    }
    const start = findTapTarget(xml, ["СТАРТ"]);
    if (start) {
      sh(serial, `input tap ${start.x} ${start.y}`);
      await sleep(4000);
      continue;
    }
    await sleep(2500);
  }
  return uiTexts(dumpUi(serial)).some((t) => /Защищено|Проверено|VPN работает/.test(t));
}

function httpGet(localPort, requestPath, timeoutMs = 7000) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: "127.0.0.1", port: localPort, path: requestPath, timeout: timeoutMs }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("timeout", () => {
      req.destroy(new Error("timeout"));
    });
    req.on("error", reject);
  });
}

function rawProxyStatus(localPort, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(localPort, "127.0.0.1");
    let data = "";
    socket.setTimeout(timeoutMs);
    const done = () => {
      socket.destroy();
      const match = data.match(/^HTTP\/1\.[01] (\d{3})/);
      resolve(match ? Number(match[1]) : 0);
    };
    socket.on("connect", () => {
      socket.write(`GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n`);
    });
    socket.on("data", (chunk) => {
      data += chunk.toString("utf8");
      if (data.includes("\r\n\r\n")) done();
    });
    socket.on("timeout", done);
    socket.on("end", done);
    socket.on("error", reject);
  });
}

function parseListeningPorts(netstat) {
  const ports = new Set();
  for (const line of netstat.split(/\r?\n/)) {
    if (!/\sLISTEN\s|LISTEN$/i.test(line)) continue;
    const m = line.match(/:(\d{4,5})\s/);
    if (m) ports.add(Number(m[1]));
  }
  return ports;
}

function expectedTextsFor(url) {
  if (url.includes("//www.google.com")) return ["КАРТИНКИ", "Картинки", "Images", "ВСЕ", "All", "Поиск", "Search"];
  if (url.includes("aistudio.google.com")) return ["Gemini", "API", "Ключи", "Get started", "Get API key", "Sign in", "Войти", "Игровая площадка", "AI Studio", "Google AI", "последнюю версию", "установите приложение", "Обновить"];
  return [];
}

async function main() {
  const serial = findSerial();
  if (!serial) {
    console.error("FAIL  device — no ADB device in 'device' state (подключите телефон и разрешите отладку)");
    process.exit(1);
  }
  console.log(`device: ${serial}`);
  if (apkPath) {
    if (!fs.existsSync(apkPath)) {
      record("install APK", false, `файл не найден: ${apkPath}`);
      summarize(serial, crashBaseline(serial));
      return;
    }
    try {
      const installOut = execFileSync(adbBin, ["-s", serial, "install", "-r", apkPath], { encoding: "utf8", timeout: 120000 });
      record("install APK", /Success/i.test(installOut), installOut.trim().split(/\r?\n/).pop());
    } catch (err) {
      record("install APK", false, (err.stderr || err.message || "").toString().trim().slice(0, 200));
      summarize(serial, crashBaseline(serial));
      return;
    }
    sh(serial, `am force-stop ${PKG}`);
    await sleep(1500);
  }
  const baseCrash = crashBaseline(serial);

  const pkgInfo = sh(serial, `dumpsys package ${PKG} | grep -E 'versionCode=|versionName='`);
  const versionName = (pkgInfo.match(/versionName=([^\s]+)/) || [])[1] || "?";
  const versionCode = (pkgInfo.match(/versionCode=(\d+)/) || [])[1] || "?";
  record("package installed", versionName !== "?", `${PKG} ${versionName} (${versionCode})`);

  const connected = await ensureConnected(serial);
  const texts = uiTexts(dumpUi(serial));
  record("VPN connected in RoadShield UI", connected, connected ? "статус защиты найден" : "откройте приложение и включите VPN");
  if (!connected) {
    summarize(serial, baseCrash);
    return;
  }
  record("version shown in UI matches package", texts.some((t) => t === `v${versionName}`), `v${versionName}`);

  const netstat = sh(serial, "netstat -tln");
  const ports = parseListeningPorts(netstat);
  const mixedPort = [...ports].find((p) => p >= 10808 && p <= 10838);
  const pacPort = [...ports].find((p) => p >= 10809 && p <= 10839 && p !== mixedPort);
  record("mixed inbound listening", Boolean(mixedPort), mixedPort ? `port ${mixedPort}` : "порт 10808..10838 не слушается");
  record("PAC server listening", Boolean(pacPort), pacPort ? `port ${pacPort}` : "порт 10809..10839 не слушается");

  if (mixedPort && pacPort) {
    const pc = 18189;
    const mc = 18188;
    try {
      adbRaw(serial, "forward", `tcp:${pc}`, `tcp:${pacPort}`);
      const pac = await httpGet(pc, "/proxy.pac");
      const proxyPortInPac = Number((pac.body.match(/var PROXY_PORT = (\d+);/) || [])[1] || -1);
      record("PAC HTTP 200", pac.status === 200, `len=${pac.body.length}`);
      record(
        "PAC valid and fail-closed-safe",
        pac.body.includes("FindProxyForURL") && !/dnsResolve\s*\(/.test(pac.body) && proxyPortInPac === mixedPort,
        `FindProxyForURL=${pac.body.includes("FindProxyForURL")} dnsResolveCall=${/dnsResolve\s*\(/.test(pac.body)} PROXY_PORT=${proxyPortInPac}`,
      );

      adbRaw(serial, "forward", `tcp:${mc}`, `tcp:${mixedPort}`);
      const proxyStatus = await rawProxyStatus(mc);
      record("mixed proxy requires auth (407)", proxyStatus === 407, `status=${proxyStatus}`);
    } finally {
      try {
        adbRaw(serial, "forward", "--remove", `tcp:${pc}`);
      } catch {
        /* ignore */
      }
      try {
        adbRaw(serial, "forward", "--remove", `tcp:${mc}`);
      } catch {
        /* ignore */
      }
    }
  }

  if (!noWeb) {
    const urls = ["https://www.google.com/", "https://aistudio.google.com/", "https://api.ipify.org/"];
    let exitIp = "";
    for (const url of urls) {
      sh(serial, `am start -a android.intent.action.VIEW -d '${url}' -f 0x10000000`);
      const expected = expectedTextsFor(url);
      await sleep(14000); const deadline = Date.now() + 45000;
      let pageTexts = [];
      let matched = false;
      let errorMarker = false;
      while (Date.now() < deadline) {
        await sleep(url.includes("api.ipify") ? 2500 : 4000);
        pageTexts = uiTexts(dumpUi(serial));
        errorMarker = pageTexts.some((t) => /не удалось открыть|нет подключения к интернету|err_connection|err_name_not_resolved|сайт недоступен/i.test(t));
        if (url.includes("ipify")) {
          matched = pageTexts.some((t) => /\b\d{1,3}(\.\d{1,3}){3}\b/.test(t));
        } else {
          matched = expected.some((token) => pageTexts.some((t) => t.includes(token)));
        }
        if (matched || errorMarker) break;
      }
      if (url.includes("ipify")) {
        exitIp = (pageTexts.find((t) => /\b\d{1,3}(\.\d{1,3}){3}\b/.test(t)) || "").match(/\b\d{1,3}(\.\d{1,3}){3}\b/)?.[0] || "";
        record("api.ipify.org returns exit IP", Boolean(exitIp), exitIp || "IP не найден");
        continue;
      }
      const loaded = matched && !errorMarker;
      record(`${url} loads via tunnel`, loaded, loaded ? "контент найден" : errorMarker ? "страница ошибки" : `контент не найден: ${pageTexts.slice(0, 6).join(" | ")}`);
    }
    if (exitIp) console.log(`exit IP: ${exitIp}`);
  }

  summarize(serial, baseCrash);
}

function summarize(serial, baseCrash) {
  const finalCrash = crashBaseline(serial);
  record("no new app crashes during smoke", finalCrash <= baseCrash, `baseline=${baseCrash} final=${finalCrash}`);
  const failed = results.filter((r) => !r.ok);
  console.log(`\nSUMMARY: ${results.length - failed.length}/${results.length} checks passed`);
  process.exit(failed.length === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error("FAIL  smoke crashed:", err.message);
  process.exit(1);
});
