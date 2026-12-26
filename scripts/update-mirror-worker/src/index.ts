/**
 * Standalone RoadShield APK Update Mirror Worker.
 * Intentionally contains ZERO VLESS / WebSocket / cloudflare:sockets code so Cloudflare's
 * workers.dev edge filter never blocks `/updates/*` with error 1101.
 */

export interface Env {
  RELEASES: {
    get(key: string, type?: "text" | "arrayBuffer"): Promise<string | ArrayBuffer | null>;
  };
}

const LATEST_KEY = "updates/latest.json";
const DESKTOP_LATEST_KEY = "updates/desktop-latest.json";
const APK_KEY = "updates/roadshield.apk";

function parseRange(header: string | null, total: number): [number, number] | null {
  if (!header) return null;
  const match = header.trim().match(/^bytes=(\d+)-(\d*)$/i);
  if (!match) return null;
  const start = Number(match[1]);
  const end = match[2] ? Number(match[2]) : total - 1;
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || start >= total || end < start) {
    return null;
  }
  return [start, Math.min(end, total - 1)];
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405 });
    }
    if (url.pathname === "/" || url.pathname === "/health") {
      return new Response("RoadShield updates mirror: OK", {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    }
    if (url.pathname === "/updates/latest.json") {
      const manifest = await env.RELEASES.get(LATEST_KEY, "text");
      if (typeof manifest !== "string") {
        return new Response("Not Found", { status: 404 });
      }
      return new Response(request.method === "HEAD" ? null : manifest, {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "public, max-age=60",
        },
      });
    }
    if (url.pathname === "/updates/desktop-latest.json") {
      const manifest = await env.RELEASES.get(DESKTOP_LATEST_KEY, "text");
      if (typeof manifest !== "string") {
        return new Response("Not Found", { status: 404 });
      }
      return new Response(request.method === "HEAD" ? null : manifest, {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-cache",
        },
      });
    }
    if (url.pathname === "/updates/roadshield.apk") {
      const data = await env.RELEASES.get(APK_KEY, "arrayBuffer");
      if (!(data instanceof ArrayBuffer)) {
        return new Response("Not Found", { status: 404 });
      }
      const total = data.byteLength;
      const rangeHeader = request.headers.get("Range");
      if (rangeHeader) {
        const range = parseRange(rangeHeader, total);
        if (!range) {
          return new Response(null, {
            status: 416,
            headers: { "content-range": `bytes */${total}`, "accept-ranges": "bytes" },
          });
        }
        const [start, end] = range;
        const slice = data.slice(start, end + 1);
        return new Response(request.method === "HEAD" ? null : slice, {
          status: 206,
          headers: {
            "content-type": "application/vnd.android.package-archive",
            "content-length": String(slice.byteLength),
            "content-range": `bytes ${start}-${end}/${total}`,
            "accept-ranges": "bytes",
            "cache-control": "public, max-age=300",
          },
        });
      }
      return new Response(request.method === "HEAD" ? null : data, {
        status: 200,
        headers: {
          "content-type": "application/vnd.android.package-archive",
          "content-length": String(total),
          "accept-ranges": "bytes",
          "cache-control": "public, max-age=300",
        },
      });
    }
    return new Response("Not Found", { status: 404 });
  },
};
