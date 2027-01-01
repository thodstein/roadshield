// Private panel wizard helpers (P1.5): 3x-ui / Marzban / S-UI subscription URLs.
// Mirrors core-network PanelSubscription.kt validation rules for parity between Android and Desktop.

export type PanelKind = "Marzban" | "3x-ui" | "S-UI" | "Панель";

const TOKEN_RE = /^[A-Za-z0-9._~-]{3,128}$/;

export function panelKindOf(url: string): PanelKind {
  const lower = url.toLowerCase();
  if (lower.includes("marzban")) return "Marzban";
  if (lower.includes("3x-ui") || lower.includes("x-ui")) return "3x-ui";
  if (lower.includes("s-ui") || lower.includes("sui")) return "S-UI";
  return "Панель";
}

/** Normalizes a pasted HTTPS subscription URL; returns null for unsafe input. */
export function normalizePanelInput(raw: string): string | null {
  const value = raw.trim();
  if (!value || /\s/.test(value)) return null;
  if (!value.toLowerCase().startsWith("https://")) return null;
  const rest = value.slice("https://".length);
  if (!rest) return null;
  const slash = rest.indexOf("/");
  const hostPort = slash >= 0 ? rest.slice(0, slash) : rest;
  if (!hostPort || hostPort.includes("@")) return null;
  const colon = hostPort.indexOf(":");
  const host = colon >= 0 ? hostPort.slice(0, colon) : hostPort;
  if (!host || !/^[A-Za-z0-9.-]+$/.test(host)) return null;
  const portPart = colon >= 0 ? hostPort.slice(colon + 1) : "";
  if (portPart) {
    const port = Number(portPart);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  }
  const path = slash >= 0 ? rest.slice(slash + 1) : "";
  if (!path) return null;
  if (/[?#]/.test(path)) return null;
  const segments = path.replace(/\/+$/, "").split("/").filter(Boolean);
  if (!segments.length || segments.some((s) => !TOKEN_RE.test(s))) return null;
  return `https://${hostPort}/${segments.join("/")}`;
}

export function isPanelSubscriptionUrl(raw: string): boolean {
  const normalized = normalizePanelInput(raw);
  return normalized !== null && normalized.includes("/sub/");
}

/** Builds `https://host[:port]/sub/<token>` from a panel base URL and token. */
export function buildFromPanel(baseUrl: string, token: string): string | null {
  const base = baseUrl.trim().replace(/\/+$/, "");
  const cleanToken = token.trim();
  if (!base || !base.toLowerCase().startsWith("https://")) return null;
  if (!TOKEN_RE.test(cleanToken)) return null;
  const rest = base.slice("https://".length);
  if (!rest || rest.includes("/") || rest.includes("@")) return null;
  return normalizePanelInput(`https://${rest}/sub/${cleanToken}`);
}

export function resolvePanelUrl(baseUrl: string, token: string): string | null {
  const input = baseUrl.trim();
  if (!input) return null;
  if (!token.trim()) {
    const normalized = normalizePanelInput(input);
    return normalized && isPanelSubscriptionUrl(normalized) ? normalized : null;
  }
  return buildFromPanel(input, token);
}
