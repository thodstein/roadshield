#!/usr/bin/env node
// RoadShield vpn-toolkit self-test: gates + sing-box validator + PAC validator (positive, negative, templates).

import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import {
  checkPac,
  formatPac,
  formatSingbox,
  runGates,
  validateSingbox,
} from "../.opencode/plugins/vpn-toolkit/core.ts";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

let passed = 0;
let failed = 0;

function check(name, condition, detail = "") {
  if (condition) {
    passed++;
    console.log(`  PASS  ${name}`);
  } else {
    failed++;
    console.log(`  FAIL  ${name}${detail ? " — " + detail : ""}`);
  }
}

function firstError(report) {
  return report.errors && report.errors.length > 0 ? report.errors[0] : "<no errors>";
}

const PLACEHOLDER_VALUES = {
  "<LOCAL_CLASH_API_SECRET>": "test-clash-api-secret",
  "<WARP_IPV6_ADDRESS>": "2606:4700:110:8a36:df92:102a:9602:fa18",
  "<WARP_PRIVATE_KEY_X25519>": "test-warp-private-key-value",
  "<CLEAN_CLOUDFLARE_IP_OR_WORKER_HOST>": "worker.example.com",
  "<WORKER_UUID>": "test-worker-uuid-value",
  "<WORKER_DOMAIN>": "worker.example.com",
  "<CLEAN_PROXY_IP>": "203.0.113.10",
  "<SMART_DNS_DOH_HOST>": "dns.example.com",
  "<HOTSPOT_PROXY_USER>": "rsuser",
  "<HOTSPOT_PROXY_PASSWORD>": "test-hotspot-password",
};

function substituteAll(node) {
  if (typeof node === "string") {
    let s = node;
    for (const [key, value] of Object.entries(PLACEHOLDER_VALUES)) {
      s = s.split(key).join(value);
    }
    return s;
  }
  if (Array.isArray(node)) return node.map(substituteAll);
  if (node && typeof node === "object") {
    const out = {};
    for (const [k, v] of Object.entries(node)) out[k] = substituteAll(v);
    return out;
  }
  return node;
}

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function makeTemplatePac(referencePac) {
  return referencePac
    .replace('var PHONE_IP = "192.168.43.1";', 'var PHONE_IP = "{{PHONE_IP}}";')
    .replace("var PROXY_PORT = 10808;", "var PROXY_PORT = {{PROXY_PORT}};")
    .replace("var FULL_TUNNEL_MODE = false;", "var FULL_TUNNEL_MODE = {{FULL_TUNNEL_MODE}};")
    .replace("var AI_GEO_LEAK_GUARD = true;", "var AI_GEO_LEAK_GUARD = {{AI_GEO_LEAK_GUARD}};")
    .replace("var YOUTUBE_PROXY_ENABLED = true;", "var YOUTUBE_PROXY_ENABLED = {{YOUTUBE_PROXY_ENABLED}};");
}

console.log("== vpn_gates ==");
{
  const report = await runGates({ root });
  check("gates pass on repository", report.ok, report.errors.map((e) => `${e.file ?? ""}:${e.line ?? 0} ${e.message}`).join(" | "));
  check("gates scanned code files", report.scannedFiles > 0, `scanned=${report.scannedFiles}`);
}

console.log("== vpn_validate_singbox: reference and rendered ==");
const referenceJson = await readFile(resolve(root, "docs/reference/roadshield-v1.2.1-reference.json"), "utf8");
const referenceObj = JSON.parse(referenceJson);
const renderedObj = substituteAll(clone(referenceObj));
const renderedJson = JSON.stringify(renderedObj, null, 2);

let rendered;

{
  const refReport = await validateSingbox({ root, allowPlaceholders: true });
  check("reference passes with allowPlaceholders", refReport.ok, firstError(refReport) + " | " + formatSingbox(refReport).slice(0, 300));
  check("reference has placeholders warnings", refReport.warnings.some((w) => w.includes("placeholder")), refReport.warnings.join(" | "));

  const strictRef = await validateSingbox({ root, allowPlaceholders: false });
  check("reference fails without allowPlaceholders", !strictRef.ok && strictRef.errors.some((e) => e.includes("placeholder")));

  rendered = await validateSingbox({ config: renderedJson, allowPlaceholders: false });
  check("rendered config passes without placeholders", rendered.ok, firstError(rendered));

  check("no placeholders remain in rendered JSON", !/<[A-Z][A-Z0-9_]*>/.test(renderedJson) && !/\{\{[A-Z0-9_]+\}\}/.test(renderedJson));
}

console.log("== vpn_validate_singbox: negative cases ==");
{
  const invalidJson = await validateSingbox({ config: "{ not json", allowPlaceholders: false });
  check("invalid JSON rejected", !invalidJson.ok);

  const cases = [
    {
      name: "YouTube through Cloudflare Worker rejected",
      mutate: (c) => c.outbounds.find((o) => o.tag === "youtube-out").outbounds.push("cf-worker-vless-out"),
      expect: "youtube-out",
    },
    {
      name: "Claude direct fallback rejected",
      mutate: (c) => c.outbounds.find((o) => o.tag === "claude-out").outbounds.push("direct-out"),
      expect: "claude-out",
    },
    {
      name: "Claude without ai-leak-guard-block rejected",
      mutate: (c) => {
        const o = c.outbounds.find((x) => x.tag === "claude-out");
        o.outbounds = o.outbounds.filter((x) => x !== "ai-leak-guard-block");
      },
      expect: "ai-leak-guard-block",
    },
    {
      name: "ai-general-out without AI Guard rejected",
      mutate: (c) => {
        const o = c.outbounds.find((x) => x.tag === "ai-general-out");
        o.outbounds = o.outbounds.filter((x) => x !== "ai-leak-guard-block");
      },
      expect: "ai-leak-guard-block",
    },
    {
      name: "flat mixed-family rule rejected",
      mutate: (c) => c.route.rules.push({ domain_suffix: ["example.org"], ip_cidr: ["203.0.113.0/24"], outbound: "telegram-out" }),
      expect: "logical",
    },
    {
      name: "logical mode and rejected",
      mutate: (c) => {
        const r = c.route.rules.find((x) => x.type === "logical" && x.outbound === "claude-out");
        r.mode = "and";
      },
      expect: 'mode must be "or"',
    },
    {
      name: "logical rule mixing families at top level rejected",
      mutate: (c) => {
        const r = c.route.rules.find((x) => x.type === "logical" && x.outbound === "claude-out");
        r.domain_keyword = ["claude"];
      },
      expect: "nested rules",
    },
    {
      name: "warp s1 != 0 rejected",
      mutate: (c) => {
        c.outbounds.find((o) => o.tag === "warp-amnezia-out").s1 = 1;
      },
      expect: "s1",
    },
    {
      name: "warp h2 != 2 rejected",
      mutate: (c) => {
        c.outbounds.find((o) => o.tag === "warp-amnezia-out").h2 = 7;
      },
      expect: "h2",
    },
    {
      name: "warp jc out of range rejected",
      mutate: (c) => {
        c.outbounds.find((o) => o.tag === "warp-amnezia-out").jc = 9;
      },
      expect: "jc",
    },
    {
      name: "warp jmin/jmax order rejected",
      mutate: (c) => {
        const w = c.outbounds.find((o) => o.tag === "warp-amnezia-out");
        w.jmin = 60;
        w.jmax = 60;
      },
      expect: "jmin",
    },
    {
      name: "warp wrong peer key rejected",
      mutate: (c) => {
        c.outbounds.find((o) => o.tag === "warp-amnezia-out").peer_public_key = "AAAA";
      },
      expect: "peer_public_key",
    },
    {
      name: "vless early data mismatch rejected",
      mutate: (c) => {
        c.outbounds.find((o) => o.tag === "cf-worker-vless-out").transport.max_early_data = 1024;
      },
      expect: "max_early_data",
    },
    {
      name: "missing hijack-dns rejected",
      mutate: (c) => {
        c.route.rules = c.route.rules.filter((r) => r.action !== "hijack-dns");
      },
      expect: "hijack-dns",
    },
    {
      name: "dns-proxy detour direct-out rejected",
      mutate: (c) => {
        c.dns.servers.find((s) => s.tag === "dns-proxy").detour = "direct-out";
      },
      expect: "dns-proxy.detour",
    },
    {
      name: "mixed inbound without users rejected",
      mutate: (c) => {
        c.inbounds.find((i) => i.type === "mixed").users = [];
      },
      expect: "users",
    },
    {
      name: "mixed inbound on 127.0.0.1 rejected",
      mutate: (c) => {
        c.inbounds.find((i) => i.type === "mixed").listen = "127.0.0.1";
      },
      expect: "listen",
    },
    {
      name: "empty clash secret rejected",
      mutate: (c) => {
        c.experimental.clash_api.secret = "";
      },
      expect: "clash_api.secret",
    },
    {
      name: "missing Claude domain rejected",
      mutate: (c) => {
        const r = c.route.rules.find((x) => x.type === "logical" && x.outbound === "claude-out");
        r.rules[0].domain_suffix = r.rules[0].domain_suffix.filter((d) => d !== "claude.ai");
      },
      expect: "claude.ai",
    },
    {
      name: "missing Telegram CIDR rejected",
      mutate: (c) => {
        const r = c.route.rules.find((x) => x.type === "logical" && x.outbound === "telegram-out");
        const cidrRule = r.rules.find((x) => Array.isArray(x.ip_cidr));
        cidrRule.ip_cidr = cidrRule.ip_cidr.filter((x) => x !== "91.108.4.0/22");
      },
      expect: "91.108.4.0/22",
    },
    {
      name: "unknown rule_set reference rejected",
      mutate: (c) => {
        const r = c.route.rules.find((x) => x.type === "logical" && x.outbound === "telegram-out");
        r.rules[2].rule_set.push("rs-missing");
      },
      expect: "rs-missing",
    },
    {
      name: "unknown outbound reference rejected",
      mutate: (c) => {
        c.outbounds.find((o) => o.tag === "telegram-out").outbounds.push("missing-out");
      },
      expect: "missing-out",
    },
    {
      name: "unfilled placeholder rejected without allowPlaceholders",
      mutate: (c) => {
        c.experimental.clash_api.secret = "<LOCAL_CLASH_API_SECRET>";
      },
      expect: "placeholder",
    },
  ];

  for (const tc of cases) {
    const cfg = clone(renderedObj);
    tc.mutate(cfg);
    const report = await validateSingbox({ config: JSON.stringify(cfg), allowPlaceholders: false });
    const matched = report.errors.some((e) => e.toLowerCase().includes(tc.expect.toLowerCase()));
    check(tc.name, !report.ok && matched, `expect="${tc.expect}" errors=[${report.errors.slice(0, 3).join(" | ")}]`);
  }
}

console.log("== vpn_check_pac: reference and template ==");
const referencePac = await readFile(resolve(root, "docs/reference/roadshield-v1.2.1-proxy.pac"), "utf8");

{
  const pacReport = await checkPac({ root });
  check("reference PAC passes", pacReport.ok, pacReport.errors.slice(0, 3).join(" | "));
  check("reference PAC matrix has >= 50 cases", pacReport.cases.length >= 50, `cases=${pacReport.cases.length}`);
  check("reference PAC matrix all pass", pacReport.cases.every((c) => c.pass), pacReport.cases.filter((c) => !c.pass).map((c) => c.name).join(", "));
  check("strict proxy has no DIRECT", !/DIRECT/i.test(pacReport.strictProxy), pacReport.strictProxy);
  check("fallback proxy includes DIRECT", pacReport.fallbackProxy === pacReport.strictProxy + "; DIRECT", pacReport.fallbackProxy);

  if (!pacReport.ok) console.log(formatPac(pacReport));

  const template = makeTemplatePac(referencePac);
  check(
    "template builder placed all 5 code placeholders",
    template.includes('var PHONE_IP = "{{PHONE_IP}}";') &&
      template.includes("var PROXY_PORT = {{PROXY_PORT}};") &&
      template.includes("var FULL_TUNNEL_MODE = {{FULL_TUNNEL_MODE}};") &&
      template.includes("var AI_GEO_LEAK_GUARD = {{AI_GEO_LEAK_GUARD}};") &&
      template.includes("var YOUTUBE_PROXY_ENABLED = {{YOUTUBE_PROXY_ENABLED}};"),
  );

  const templateAllowed = await checkPac({ content: template, allowPlaceholders: true });
  check("PAC template passes with allowPlaceholders", templateAllowed.ok, templateAllowed.errors.slice(0, 3).join(" | "));
  check("PAC template emits placeholder warning", templateAllowed.warnings.some((w) => w.includes("placeholder")), templateAllowed.warnings.join(" | "));

  const templateRejected = await checkPac({ content: template, allowPlaceholders: false });
  check("PAC template fails without allowPlaceholders", !templateRejected.ok && templateRejected.errors.some((e) => e.includes("placeholder")));

  const unknownPlaceholder = await checkPac({
    content: template.replace("var CUSTOM_PROXY_DOMAINS = [];", 'var CUSTOM_PROXY_DOMAINS = ["{{UNKNOWN_PLACEHOLDER}}"];'),
    allowPlaceholders: true,
  });
  check("unknown PAC placeholder rejected", !unknownPlaceholder.ok && unknownPlaceholder.errors.some((e) => e.includes("UNKNOWN_PLACEHOLDER")));

  const renderedPac = template
    .replace('var PHONE_IP = "{{PHONE_IP}}";', 'var PHONE_IP = "192.168.43.1";')
    .replace("var PROXY_PORT = {{PROXY_PORT}};", "var PROXY_PORT = 10808;")
    .replace("var FULL_TUNNEL_MODE = {{FULL_TUNNEL_MODE}};", "var FULL_TUNNEL_MODE = false;")
    .replace("var AI_GEO_LEAK_GUARD = {{AI_GEO_LEAK_GUARD}};", "var AI_GEO_LEAK_GUARD = true;")
    .replace("var YOUTUBE_PROXY_ENABLED = {{YOUTUBE_PROXY_ENABLED}};", "var YOUTUBE_PROXY_ENABLED = true;");
  const renderedPacReport = await checkPac({ content: renderedPac, allowPlaceholders: false });
  check("rendered PAC without placeholders passes", renderedPacReport.ok, renderedPacReport.errors.slice(0, 3).join(" | "));

  const customPortPac = referencePac
    .replace('var PHONE_IP = "192.168.43.1";', 'var PHONE_IP = "10.20.30.40";')
    .replace("var PROXY_PORT = 10808;", "var PROXY_PORT = 12080;");
  const customPortReport = await checkPac({ content: customPortPac });
  check("custom phone IP/port PAC passes", customPortReport.ok && customPortReport.strictProxy === "PROXY 10.20.30.40:12080; SOCKS5 10.20.30.40:12080", customPortReport.errors.slice(0, 2).join(" | "));
}

console.log("== vpn_check_pac: negative cases ==");
{
  const pacNegative = [
    {
      name: "dnsResolve call rejected",
      content: referencePac.replace("function FindProxyForURL(url, host) {", "function FindProxyForURL(url, host) {\n  var resolved = dnsResolve(host);"),
      expect: "dnsResolve",
    },
    {
      name: "AI branch without fail-closed rejected",
      content: referencePac.replace(
        "return AI_GEO_LEAK_GUARD ? HTTP_AND_SOCKS_STRICT : HTTP_AND_SOCKS_FALLBACK;",
        "return HTTP_AND_SOCKS_FALLBACK;",
      ),
      expect: "matrix FAIL",
    },
    {
      name: "missing .ru bypass rejected",
      content: referencePac.replace('  ".ru",\n', ""),
      expect: "matrix FAIL",
    },
    {
      name: "missing Windows Update bypass rejected",
      content: referencePac.replace('  "windowsupdate.com",\n', ""),
      expect: "matrix FAIL",
    },
    {
      name: "missing FindProxyForURL rejected",
      content: referencePac.replace("function FindProxyForURL(url, host)", "function FindProxyForURLX(url, host)"),
      expect: "FindProxyForURL",
    },
    {
      name: "missing required identifier rejected",
      content: referencePac.replaceAll("CUSTOM_PROXY_DOMAINS", "OTHER_DOMAINS"),
      expect: "CUSTOM_PROXY_DOMAINS",
    },
    {
      name: "strict proxy with DIRECT rejected",
      content: referencePac.replace(
        'var HTTP_AND_SOCKS_STRICT = "PROXY " + PHONE_IP + ":" + PROXY_PORT + "; SOCKS5 " + PHONE_IP + ":" + PROXY_PORT;',
        'var HTTP_AND_SOCKS_STRICT = "PROXY " + PHONE_IP + ":" + PROXY_PORT + "; SOCKS5 " + PHONE_IP + ":" + PROXY_PORT + "; DIRECT";',
      ),
      expect: "STRICT",
    },
    {
      name: "runtime exception rejected",
      content: referencePac.replace("function FindProxyForURL(url, host) {", "function FindProxyForURL(url, host) {\n  missingFunctionCall();"),
      expect: "matrix FAIL",
    },
  ];

  for (const tc of pacNegative) {
    const report = await checkPac({ content: tc.content });
    const matched = report.errors.some((e) => e.toLowerCase().includes(tc.expect.toLowerCase()));
    check(tc.name, !report.ok && matched, `expect="${tc.expect}" errors=[${report.errors.slice(0, 3).join(" | ")}]`);
  }
}

console.log(`\nTOTAL: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exitCode = 1;
}
