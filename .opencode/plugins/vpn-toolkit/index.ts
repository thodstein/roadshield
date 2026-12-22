import { Plugin } from "@opencode/plugin";
import {
  checkPac,
  formatGates,
  formatPac,
  formatSingbox,
  runGates,
  validateSingbox,
} from "./core.ts";

type GatesInput = {
  root?: string;
};

type SingboxInput = {
  path?: string;
  config?: string;
  allowPlaceholders?: boolean;
};

type PacInput = {
  path?: string;
  content?: string;
  allowPlaceholders?: boolean;
};

/**
 * RoadShield vpn-toolkit (OpenCode V2 plugin).
 * Adds Code Mode tools under the `vpn` namespace:
 *   tools.vpn.gates             (vpn_gates)            — repository quality gates
 *   tools.vpn.validate_singbox  (vpn_validate_singbox) — sing-box config invariants
 *   tools.vpn.check_pac         (vpn_check_pac)        — PAC lint + behavioral matrix in node:vm
 */
export default Plugin.define({
  id: "vpn-toolkit",
  async setup(ctx) {
    const projectRoot = ctx.location.directory;

    await ctx.tool.transform((editor) => {
      editor.namespace({
        name: "vpn",
        description: "RoadShield gates, sing-box config validation, and PAC script checks",
      });

      editor.add({
        name: "gates",
        description:
          "Run RoadShield repository gates: forbidden Python files, TODO/FIXME/XXX and stub markers, hardcoded secrets/UUID/private keys, UUID in worker/wrangler.toml [vars], canonical files presence.",
        input: {
          type: "object",
          properties: {
            root: { type: "string", description: "Optional project root override (defaults to current project directory)" },
          },
          additionalProperties: false,
        },
        options: { namespace: "vpn", codemode: true },
        execute: async (input) => {
          const args = (input ?? {}) as GatesInput;
          const report = await runGates({ root: args.root ?? projectRoot });
          return { content: formatGates(report) };
        },
      });

      editor.add({
        name: "validate_singbox",
        description:
          "Validate a sing-box JSON config against RoadShield v1.2.1 invariants (outbounds/selectors, logical mode:or, YouTube never Worker, AI Guard, AmneziaWG params, VLESS/WS, DNS leak protection, mixed inbound auth, rule_set, domain coverage). Defaults to the reference config with allowPlaceholders=true.",
        input: {
          type: "object",
          properties: {
            path: { type: "string", description: "Config path relative to project root (default docs/reference/roadshield-v1.2.1-reference.json)" },
            config: { type: "string", description: "Inline JSON config text (takes precedence over path)" },
            allowPlaceholders: { type: "boolean", description: "Allow <PLACEHOLDER> values (reference/template mode). Default false for file path unless path is the reference, true is recommended for the reference." },
          },
          additionalProperties: false,
        },
        options: { namespace: "vpn", codemode: true },
        execute: async (input) => {
          const args = (input ?? {}) as SingboxInput;
          const usingReference = !args.config && (!args.path || args.path.replace(/\\/g, "/") === "docs/reference/roadshield-v1.2.1-reference.json");
          const allowPlaceholders = args.allowPlaceholders ?? usingReference;
          const report = await validateSingbox({
            root: projectRoot,
            path: args.path,
            config: args.config,
            allowPlaceholders,
          });
          return { content: formatSingbox(report) };
        },
      });

      editor.add({
        name: "check_pac",
        description:
          "Lint a RoadShield proxy.pac (no dnsResolve, required identifiers) and run the behavioral matrix in node:vm (AI/Telegram fail-closed, .ru/Windows Update/private DIRECT, YouTube flag, Full mode, custom domains). Defaults to the reference PAC. Use allowPlaceholders=true for generator templates.",
        input: {
          type: "object",
          properties: {
            path: { type: "string", description: "PAC path relative to project root (default docs/reference/roadshield-v1.2.1-proxy.pac)" },
            content: { type: "string", description: "Inline PAC script text (takes precedence over path)" },
            allowPlaceholders: { type: "boolean", description: "Allow {{...}} placeholders (template mode); they are substituted with test values before execution" },
          },
          additionalProperties: false,
        },
        options: { namespace: "vpn", codemode: true },
        execute: async (input) => {
          const args = (input ?? {}) as PacInput;
          const report = await checkPac({
            root: projectRoot,
            path: args.path,
            content: args.content,
            allowPlaceholders: args.allowPlaceholders ?? false,
          });
          return { content: formatPac(report) };
        },
      });
    });
  },
});
