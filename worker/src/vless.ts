// Pure VLESS/WebSocket protocol helpers for the RoadShield Cloudflare Worker.
// This module has no runtime dependencies (no cloudflare:sockets) so it can be
// unit-tested directly under Node.js 24 type stripping.

export const MIN_VLESS_HEADER_BYTES = 24;
export const MAX_DOMAIN_LENGTH = 253;
export const MAX_EARLY_DATA_BYTES = 2048;
export const MAX_EARLY_DATA_HEADER_LENGTH = 4096;
export const MAX_PROXY_TARGET_LENGTH = 300;
export const MAX_FALLBACK_PROXY_IPS = 5;

export interface ParsedVlessHeader {
  hasError: boolean;
  message?: string;
  vlessVersion: number;
  addressRemote: string;
  portRemote: number;
  rawDataIndex: number;
  isUdp: boolean;
}

export interface ProxyTarget {
  host: string;
  port: number;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+={0,2}$/;
const DOMAIN_FORBIDDEN_RE = /[\u0000-\u0020\u007f]/;
const HOST_FORBIDDEN_RE = /[\u0000-\u0020\u007f/?#@[\]\\:]/;
const IPV6_FORBIDDEN_RE = /[\u0000-\u0020\u007f/?#@[\]\\%]/;

export function normalizeUuid(value: string | null | undefined): string {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

export function isValidUuid(uuid: string): boolean {
  return typeof uuid === "string" && UUID_RE.test(uuid);
}

export function constantTimeEqual(a: string, b: string): boolean {
  const aLength = a.length;
  const bLength = b.length;
  const maxLength = Math.max(aLength, bLength);
  let diff = aLength ^ bLength;
  for (let i = 0; i < maxLength; i++) {
    const aCode = i < aLength ? a.charCodeAt(i) : 0;
    const bCode = i < bLength ? b.charCodeAt(i) : 0;
    diff |= aCode ^ bCode;
  }
  return diff === 0;
}

export function bytesToUuid(bytes: Uint8Array): string {
  if (bytes.byteLength !== 16) return "";
  let hex = "";
  for (let i = 0; i < 16; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function parseVlessHeader(buffer: Uint8Array, expectedUuid: string): ParsedVlessHeader {
  const empty: ParsedVlessHeader = {
    hasError: true,
    vlessVersion: 0,
    addressRemote: "",
    portRemote: 0,
    rawDataIndex: 0,
    isUdp: false,
  };

  const normalizedExpected = normalizeUuid(expectedUuid);
  if (!isValidUuid(normalizedExpected)) {
    return { ...empty, message: "Invalid UUID" };
  }

  if (buffer.byteLength < MIN_VLESS_HEADER_BYTES) {
    return { ...empty, message: "Invalid VLESS packet length" };
  }

  // VLESS version 0 is the only version supported by the protocol.
  const version = buffer[0];
  if (version !== 0) {
    return { ...empty, message: "Unsupported VLESS version" };
  }

  const packetUuid = bytesToUuid(buffer.subarray(1, 17));
  if (!constantTimeEqual(packetUuid, normalizedExpected)) {
    return { ...empty, message: "Invalid UUID" };
  }

  const optLength = buffer[17];
  const commandIndex = 18 + optLength;
  if (commandIndex + 4 > buffer.byteLength) {
    return { ...empty, message: "Malformed VLESS header" };
  }

  const command = buffer[commandIndex];
  if (command !== 1 && command !== 2) {
    return { ...empty, message: "Unsupported VLESS command" };
  }
  const isUdp = command === 2;

  const portRemote = (buffer[commandIndex + 1] << 8) | buffer[commandIndex + 2];
  if (portRemote < 1 || portRemote > 65535) {
    return { ...empty, message: "Invalid port" };
  }

  const addressType = buffer[commandIndex + 3];
  let addressIndex = commandIndex + 4;
  let addressRemote: string;

  if (addressType === 1) {
    if (addressIndex + 4 > buffer.byteLength) {
      return { ...empty, message: "Invalid IPv4" };
    }
    addressRemote = `${buffer[addressIndex]}.${buffer[addressIndex + 1]}.${buffer[addressIndex + 2]}.${buffer[addressIndex + 3]}`;
    addressIndex += 4;
  } else if (addressType === 2) {
    if (addressIndex >= buffer.byteLength) {
      return { ...empty, message: "Invalid domain length" };
    }
    const domainLength = buffer[addressIndex];
    addressIndex += 1;
    if (
      domainLength <= 0 ||
      domainLength > MAX_DOMAIN_LENGTH ||
      addressIndex + domainLength > buffer.byteLength
    ) {
      return { ...empty, message: "Invalid domain length" };
    }
    addressRemote = new TextDecoder().decode(buffer.subarray(addressIndex, addressIndex + domainLength));
    if (addressRemote.length === 0 || DOMAIN_FORBIDDEN_RE.test(addressRemote)) {
      return { ...empty, message: "Invalid domain" };
    }
    addressIndex += domainLength;
  } else if (addressType === 3) {
    if (addressIndex + 16 > buffer.byteLength) {
      return { ...empty, message: "Invalid IPv6" };
    }
    const view = new DataView(buffer.buffer, buffer.byteOffset + addressIndex, 16);
    const segments: string[] = [];
    for (let i = 0; i < 8; i++) {
      segments.push(view.getUint16(i * 2).toString(16));
    }
    addressRemote = `[${segments.join(":")}]`;
    addressIndex += 16;
  } else {
    return { ...empty, message: "Unknown address type" };
  }

  if (!Number.isFinite(addressIndex) || addressIndex > buffer.byteLength) {
    return { ...empty, message: "Malformed VLESS address" };
  }

  return {
    hasError: false,
    vlessVersion: version,
    addressRemote,
    portRemote,
    rawDataIndex: addressIndex,
    isUdp,
  };
}

function parsePortStrict(value: string): number | null {
  if (!/^[0-9]{1,5}$/.test(value)) return null;
  const port = Number(value);
  return port >= 1 && port <= 65535 ? port : null;
}

function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isValidHostName(host: string): boolean {
  return host.length > 0 && host.length <= 253 && !HOST_FORBIDDEN_RE.test(host);
}

function isIpv6Literal(host: string): boolean {
  if (host.length === 0 || host.length > 45 || !host.includes(":") || IPV6_FORBIDDEN_RE.test(host)) {
    return false;
  }
  try {
    new URL(`http://[${host}]/`);
    return true;
  } catch {
    return false;
  }
}

export function parseProxyTarget(proxyStr: string, defaultPort: number): ProxyTarget | null {
  if (typeof proxyStr !== "string" || !isValidPort(defaultPort)) return null;
  const input = proxyStr.trim();
  if (input.length === 0 || input.length > MAX_PROXY_TARGET_LENGTH) return null;

  if (input.startsWith("[")) {
    const closeIdx = input.indexOf("]");
    if (closeIdx <= 1) return null;
    const inner = input.slice(1, closeIdx);
    if (!isIpv6Literal(inner)) return null;
    const rest = input.slice(closeIdx + 1);
    let port = defaultPort;
    if (rest.length > 0) {
      if (!rest.startsWith(":")) return null;
      const explicitPort = parsePortStrict(rest.slice(1));
      if (explicitPort === null) return null;
      port = explicitPort;
    }
    return { host: `[${inner}]`, port };
  }

  const firstColon = input.indexOf(":");
  const lastColon = input.lastIndexOf(":");
  if (firstColon !== lastColon) {
    // Unbracketed IPv6 is ambiguous with host:port; require [ipv6] form.
    return null;
  }
  if (firstColon === -1) {
    if (!isValidHostName(input)) return null;
    return { host: input, port: defaultPort };
  }

  const host = input.slice(0, firstColon);
  const portText = input.slice(firstColon + 1);
  if (!isValidHostName(host)) return null;
  const port = parsePortStrict(portText);
  if (port === null) return null;
  return { host, port };
}

/**
 * Extracts the `proxyip` hint from a Worker request URL.
 *
 * sing-box v1.15 percent-encodes the `?` of `transport.path` (for example
 * `/?ed=2048&proxyip=proxyip.example:443` arrives as `/%3Fed=2048&proxyip=...`),
 * so the query string may live inside the encoded pathname instead of `searchParams`.
 * Both normal query strings and the encoded path form are supported.
 */
export function extractProxyIpFromRequestUrl(rawUrl: string | null | undefined): string | null {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 4096) return null;
  try {
    const url = new URL(rawUrl);
    const queryValue = url.searchParams.get("proxyip");
    if (queryValue !== null && queryValue.trim().length > 0) return queryValue;
    let decodedPath = url.pathname;
    try {
      decodedPath = decodeURIComponent(url.pathname);
    } catch {
      return null;
    }
    const queryIndex = decodedPath.indexOf("?");
    if (queryIndex < 0) return null;
    const pathQuery = new URLSearchParams(decodedPath.slice(queryIndex + 1));
    const pathValue = pathQuery.get("proxyip");
    return pathValue && pathValue.trim().length > 0 ? pathValue : null;
  } catch {
    return null;
  }
}

/**
 * Resolves up to `MAX_FALLBACK_PROXY_IPS` unique, validated ProxyIP targets.
 * Both `queryProxyIp` and `envProxyIp` may contain a comma-separated list.
 */
export function resolveFallbackProxyIps(
  queryProxyIp: string | null | undefined,
  envProxyIp: string | null | undefined
): string[] {
  const result: string[] = [];
  const seen = new Set<string>();
  for (const rawList of [queryProxyIp, envProxyIp]) {
    if (typeof rawList !== "string") continue;
    for (const part of rawList.split(",")) {
      const candidate = part.trim();
      if (candidate.length === 0 || candidate.length > MAX_PROXY_TARGET_LENGTH) continue;
      if (parseProxyTarget(candidate, 443) === null) continue;
      const key = candidate.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      result.push(candidate);
      if (result.length >= MAX_FALLBACK_PROXY_IPS) {
        return result;
      }
    }
  }
  return result;
}

export function resolveFallbackProxyIp(
  queryProxyIp: string | null | undefined,
  envProxyIp: string | null | undefined
): string {
  return resolveFallbackProxyIps(queryProxyIp, envProxyIp)[0] ?? "";
}

export function isWebSocketUpgradeHeader(headerValue: string | null | undefined): boolean {
  return typeof headerValue === "string" && headerValue.trim().toLowerCase() === "websocket";
}

export function base64UrlToUint8Array(
  input: string,
  maxBytes: number = MAX_EARLY_DATA_BYTES
): Uint8Array | null {
  if (typeof input !== "string" || !Number.isInteger(maxBytes) || maxBytes < 0) return null;
  const trimmed = input.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_EARLY_DATA_HEADER_LENGTH) return null;
  if (!BASE64URL_RE.test(trimmed)) return null;

  const unpadded = trimmed.replace(/=+$/, "");
  if (unpadded.length === 0 || unpadded.length % 4 === 1) return null;
  if (trimmed.length !== unpadded.length && trimmed.length % 4 !== 0) return null;

  const estimatedBytes = Math.floor((unpadded.length * 3) / 4);
  if (estimatedBytes > maxBytes) return null;

  const normalized = unpadded.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), "=");
  try {
    const binary = atob(padded);
    if (binary.length > maxBytes) return null;
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}
