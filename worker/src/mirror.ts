// Pure HTTP Range parsing and response-header helpers for the RoadShield
// update mirror. This module has no cloudflare:sockets dependency so it can
// be unit-tested directly under Node.js 24 type stripping.

export const MIRROR_MANIFEST_PATH = "/updates/latest.json";
export const MIRROR_APK_PATH = "/updates/roadshield.apk";
export const MIRROR_MANIFEST_KEY = "updates/latest.json";
export const MIRROR_APK_KEY = "updates/roadshield.apk";
export const MIRROR_ALLOWED_METHODS = "GET, HEAD";
export const MIRROR_MANIFEST_CONTENT_TYPE = "application/json; charset=utf-8";
export const MIRROR_APK_CONTENT_TYPE = "application/vnd.android.package-archive";
export const MIRROR_MANIFEST_CACHE_CONTROL = "no-store";
export const MIRROR_APK_CACHE_CONTROL = "public, max-age=300";
export const MIRROR_APK_CONTENT_DISPOSITION = 'attachment; filename="roadshield.apk"';
export const MIRROR_ACCEPT_RANGES = "bytes";
export const MAX_RANGE_HEADER_LENGTH = 128;

export interface ByteRange {
  start: number;
  end: number;
}

export type RangeParseResult =
  | { kind: "none" }
  | { kind: "invalid" }
  | { kind: "range"; start: number; end: number };

const RANGE_UNIT_RE = /^bytes=(.*)$/i;
const RANGE_SPEC_RE = /^([0-9]*)-([0-9]*)$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

/**
 * Parses a single HTTP Range header against the artifact size.
 *
 * - absent header (null/undefined) -> { kind: "none" } (full 200 response);
 * - bytes=start-, bytes=start-end (end clamped to size-1) and suffix bytes=-N;
 * - malformed, multiple, oversized, zero-length suffix, unsatisfiable or
 *   zero-sized artifact -> { kind: "invalid" } (416 with "bytes * /size").
 */
export function parseRangeHeader(
  header: string | null | undefined,
  size: number
): RangeParseResult {
  if (header === null || header === undefined) {
    return { kind: "none" };
  }
  if (typeof header !== "string" || !Number.isSafeInteger(size) || size < 0) {
    return { kind: "invalid" };
  }
  if (header.length > MAX_RANGE_HEADER_LENGTH || CONTROL_CHAR_RE.test(header)) {
    return { kind: "invalid" };
  }
  const trimmed = header.trim();
  if (trimmed.length === 0) {
    return { kind: "invalid" };
  }
  const unitMatch = RANGE_UNIT_RE.exec(trimmed);
  if (!unitMatch) {
    return { kind: "invalid" };
  }
  const specMatch = RANGE_SPEC_RE.exec(unitMatch[1]);
  if (!specMatch) {
    return { kind: "invalid" };
  }
  const startText = specMatch[1];
  const endText = specMatch[2];
  if (startText.length === 0 && endText.length === 0) {
    return { kind: "invalid" };
  }
  if (size === 0) {
    return { kind: "invalid" };
  }

  const total = BigInt(size);
  if (startText.length === 0) {
    // Suffix range: bytes=-N requests the last N bytes.
    const suffixLength = BigInt(endText);
    if (suffixLength <= 0n) {
      return { kind: "invalid" };
    }
    if (suffixLength >= total) {
      return { kind: "range", start: 0, end: size - 1 };
    }
    return { kind: "range", start: size - Number(suffixLength), end: size - 1 };
  }

  const start = BigInt(startText);
  if (start >= total) {
    return { kind: "invalid" };
  }
  if (endText.length === 0) {
    return { kind: "range", start: Number(start), end: size - 1 };
  }
  const requestedEnd = BigInt(endText);
  if (requestedEnd < start) {
    return { kind: "invalid" };
  }
  const end = requestedEnd >= total ? size - 1 : Number(requestedEnd);
  return { kind: "range", start: Number(start), end };
}

export function sliceByteRange(buffer: ArrayBuffer, start: number, end: number): Uint8Array {
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end) ||
    start < 0 ||
    end < start ||
    end >= buffer.byteLength
  ) {
    throw new RangeError("Invalid byte range");
  }
  return new Uint8Array(buffer.slice(start, end + 1));
}

export function buildManifestHeaders(): Headers {
  const headers = new Headers();
  headers.set("content-type", MIRROR_MANIFEST_CONTENT_TYPE);
  headers.set("cache-control", MIRROR_MANIFEST_CACHE_CONTROL);
  return headers;
}

export function buildApkHeaders(): Headers {
  const headers = new Headers();
  headers.set("content-type", MIRROR_APK_CONTENT_TYPE);
  headers.set("cache-control", MIRROR_APK_CACHE_CONTROL);
  headers.set("content-disposition", MIRROR_APK_CONTENT_DISPOSITION);
  headers.set("accept-ranges", MIRROR_ACCEPT_RANGES);
  return headers;
}

export function buildApkRangeHeaders(start: number, end: number, size: number): Headers {
  const headers = buildApkHeaders();
  headers.set("content-range", `bytes ${start}-${end}/${size}`);
  headers.set("content-length", String(end - start + 1));
  return headers;
}

export function buildRangeNotSatisfiableHeaders(size: number): Headers {
  const headers = new Headers();
  headers.set("content-type", "text/plain; charset=utf-8");
  headers.set("cache-control", "no-store");
  headers.set("accept-ranges", MIRROR_ACCEPT_RANGES);
  headers.set("content-range", `bytes */${size}`);
  return headers;
}
