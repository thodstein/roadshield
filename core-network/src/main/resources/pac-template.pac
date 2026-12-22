// RoadShield v1.2.1 — Reference Dynamic PAC Script (Hotspot Proxy Share)
// Served by Android app at: http://<PHONE_IP>:10809/proxy.pac
// Dynamic template placeholders substituted by RoadShield HTTP server:
//   {{PHONE_IP}}              -> e.g. 192.168.43.1
//   {{PROXY_PORT}}            -> default 10808 (sing-box mixed inbound: HTTP + SOCKS5)
//   {{FULL_TUNNEL_MODE}}      -> false ("Smart Travel Mode") | true ("All Traffic / Hotel Wi-Fi")
//   {{AI_GEO_LEAK_GUARD}}     -> true (fail-closed: no DIRECT fallback for AI/Telegram domains)
//   {{YOUTUBE_PROXY_ENABLED}} -> true (optional YouTube group, routed via WARP UDP on phone)

var PHONE_IP = "{{PHONE_IP}}";
var PROXY_PORT = {{PROXY_PORT}};
var FULL_TUNNEL_MODE = {{FULL_TUNNEL_MODE}};
var AI_GEO_LEAK_GUARD = {{AI_GEO_LEAK_GUARD}};
var YOUTUBE_PROXY_ENABLED = {{YOUTUBE_PROXY_ENABLED}};

var HTTP_AND_SOCKS_STRICT = "PROXY " + PHONE_IP + ":" + PROXY_PORT + "; SOCKS5 " + PHONE_IP + ":" + PROXY_PORT;
var HTTP_AND_SOCKS_FALLBACK = HTTP_AND_SOCKS_STRICT + "; DIRECT";

var DIRECT_TLDS = [
  ".ru",
  ".xn--p1ai",
  ".su",
  ".by",
  ".local",
  ".lan"
];

var DIRECT_SYSTEM_DOMAINS = [
  "windowsupdate.com",
  "update.microsoft.com",
  "download.windowsupdate.com",
  "dl.delivery.mp.microsoft.com",
  "msftconnecttest.com",
  "msftncsi.com"
];

var CLAUDE_DOMAINS = [
  "anthropic.com",
  "claude.ai",
  "claude.com",
  "servd-anthropic-website.b-cdn.net"
];

var OPENAI_DOMAINS = [
  "openai.com",
  "chatgpt.com",
  "oaistatic.com",
  "oaiusercontent.com",
  "auth0.openai.com",
  "ai.com",
  "sora.com"
];

var GOOGLE_AI_DOMAINS = [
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
  "ai.google.dev"
];

var TELEGRAM_DOMAINS = [
  "telegram.org",
  "t.me",
  "tdesktop.com",
  "telegra.ph",
  "telesco.pe",
  "telegram.me",
  "cdn-telegram.org"
];

var YOUTUBE_DOMAINS = [
  "youtube.com",
  "youtu.be",
  "googlevideo.com",
  "ytimg.com",
  "ggpht.com",
  "youtubei.googleapis.com"
];

// User-added domains from Live Domain Sniffer ("Что не открылось?")
var CUSTOM_PROXY_DOMAINS = [];

var TELEGRAM_IPV4_CIDRS = [
  ["91.108.4.0", "255.255.252.0"],
  ["91.108.8.0", "255.255.252.0"],
  ["91.108.12.0", "255.255.252.0"],
  ["91.108.16.0", "255.255.252.0"],
  ["91.108.20.0", "255.255.252.0"],
  ["91.108.56.0", "255.255.252.0"],
  ["149.154.160.0", "255.255.240.0"]
];

function isIpv4Literal(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function isPrivateIpv4(ip) {
  return (
    isInNet(ip, "10.0.0.0", "255.0.0.0") ||
    isInNet(ip, "172.16.0.0", "255.240.0.0") ||
    isInNet(ip, "192.168.0.0", "255.255.0.0") ||
    isInNet(ip, "127.0.0.0", "255.0.0.0") ||
    isInNet(ip, "169.254.0.0", "255.255.0.0")
  );
}

function matchesSuffixList(host, list) {
  for (var i = 0; i < list.length; i++) {
    var suffix = list[i];
    if (host === suffix || dnsDomainIs(host, "." + suffix)) {
      return true;
    }
  }
  return false;
}

function matchesTldList(host, list) {
  for (var i = 0; i < list.length; i++) {
    if (dnsDomainIs(host, list[i])) {
      return true;
    }
  }
  return false;
}

function matchesCidrList(ip, cidrs) {
  for (var i = 0; i < cidrs.length; i++) {
    if (isInNet(ip, cidrs[i][0], cidrs[i][1])) {
      return true;
    }
  }
  return false;
}

function FindProxyForURL(url, host) {
  host = (host || "").toLowerCase();

  // Strip trailing dot if present
  if (host.length > 0 && host.charAt(host.length - 1) === ".") {
    host = host.substring(0, host.length - 1);
  }

  // 1. Always bypass local / plain / loopback addresses (never call dnsResolve to avoid DNS leaks)
  if (
    isPlainHostName(host) ||
    host === "localhost" ||
    host === PHONE_IP ||
    host === "::1" ||
    host === "[::1]"
  ) {
    return "DIRECT";
  }

  if (isIpv4Literal(host)) {
    if (isPrivateIpv4(host)) {
      return "DIRECT";
    }
    if (matchesCidrList(host, TELEGRAM_IPV4_CIDRS)) {
      return AI_GEO_LEAK_GUARD ? HTTP_AND_SOCKS_STRICT : HTTP_AND_SOCKS_FALLBACK;
    }
    return FULL_TUNNEL_MODE ? HTTP_AND_SOCKS_FALLBACK : "DIRECT";
  }

  // 2. Always bypass Russian/Belarusian TLDs and heavy Windows Update traffic
  if (matchesTldList(host, DIRECT_TLDS) || matchesSuffixList(host, DIRECT_SYSTEM_DOMAINS)) {
    return "DIRECT";
  }

  // 3. AI Geo-Leak Guard: fail-closed (no DIRECT fallback) for Claude, OpenAI, Google AI (Gemini, Antigravity, Flow, NotebookLM)
  if (
    matchesSuffixList(host, CLAUDE_DOMAINS) ||
    matchesSuffixList(host, OPENAI_DOMAINS) ||
    matchesSuffixList(host, GOOGLE_AI_DOMAINS)
  ) {
    return AI_GEO_LEAK_GUARD ? HTTP_AND_SOCKS_STRICT : HTTP_AND_SOCKS_FALLBACK;
  }

  // 4. Telegram and custom user domains
  if (
    matchesSuffixList(host, TELEGRAM_DOMAINS) ||
    matchesSuffixList(host, CUSTOM_PROXY_DOMAINS)
  ) {
    return AI_GEO_LEAK_GUARD ? HTTP_AND_SOCKS_STRICT : HTTP_AND_SOCKS_FALLBACK;
  }

  // 5. Optional YouTube group (routed via WARP UDP on phone; never uses Cloudflare Worker quota)
  if (YOUTUBE_PROXY_ENABLED && matchesSuffixList(host, YOUTUBE_DOMAINS)) {
    return HTTP_AND_SOCKS_FALLBACK;
  }

  // 6. Fallback mode: Smart Travel (DIRECT) vs Hotel Wi-Fi (All Traffic)
  return FULL_TUNNEL_MODE ? HTTP_AND_SOCKS_FALLBACK : "DIRECT";
}
