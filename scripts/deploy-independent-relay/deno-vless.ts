// RoadShield Independent Relay for Deno Deploy (Zero-Cloudflare VLESS over WebSocket).
// Environment variable required: UUID (set in Deno Deploy dashboard -> Settings -> Env Vars).
// Never hardcode secrets or UUIDs in source files.

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function uuidToBytes(uuid: string): Uint8Array {
  const hex = uuid.replace(/-/g, "").toLowerCase();
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function decodeBase64Url(raw: string): Uint8Array {
  try {
    const normalized = raw.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return new Uint8Array(0);
  }
}

interface ParsedVless {
  version: number;
  host: string;
  port: number;
  payloadOffset: number;
}

function parseVlessHeader(buf: Uint8Array, expectedUuid: Uint8Array): ParsedVless | null {
  if (buf.byteLength < 24) return null;
  const version = buf[0];
  const userId = buf.subarray(1, 17);
  if (!constantTimeEqual(userId, expectedUuid)) return null;

  const optLen = buf[17];
  let offset = 18 + optLen;
  if (offset + 4 > buf.byteLength) return null;

  const command = buf[offset++];
  if (command !== 1) return null; // TCP only

  const port = (buf[offset] << 8) | buf[offset + 1];
  offset += 2;
  if (port < 1 || port > 65535) return null;

  const addrType = buf[offset++];
  let host = "";
  if (addrType === 1) {
    if (offset + 4 > buf.byteLength) return null;
    host = `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
    offset += 4;
  } else if (addrType === 2) {
    if (offset + 1 > buf.byteLength) return null;
    const len = buf[offset++];
    if (len === 0 || offset + len > buf.byteLength) return null;
    host = new TextDecoder().decode(buf.subarray(offset, offset + len));
    offset += len;
  } else if (addrType === 3) {
    if (offset + 16 > buf.byteLength) return null;
    const parts: string[] = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push(((buf[offset + i] << 8) | buf[offset + i + 1]).toString(16));
    }
    host = parts.join(":");
    offset += 16;
  } else {
    return null;
  }

  return { version, host, port, payloadOffset: offset };
}

function isBlockedHost(host: string): boolean {
  const lower = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!lower || lower === "localhost" || lower.endsWith(".local")) return true;
  if (lower === "::1" || lower === "::") return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

const configuredUuid = (Deno.env.get("UUID") ?? "").trim();
const expectedUuidBytes = UUID_REGEX.test(configuredUuid) ? uuidToBytes(configuredUuid) : null;

Deno.serve(async (req: Request): Promise<Response> => {
  const upgrade = req.headers.get("upgrade")?.toLowerCase() ?? "";
  if (upgrade !== "websocket") {
    return new Response("RoadShield Deno Relay: OK\n", {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8" },
    });
  }

  if (!expectedUuidBytes) {
    return new Response("Relay not configured", { status: 503 });
  }

  const earlyDataHeader = req.headers.get("sec-websocket-protocol") ?? "";
  const earlyBytes = earlyDataHeader ? decodeBase64Url(earlyDataHeader) : new Uint8Array(0);
  const { socket, response } = Deno.upgradeWebSocket(req);
  socket.binaryType = "arraybuffer";

  let conn: Deno.TcpConn | null = null;
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    try {
      conn?.close();
    } catch {
      // ignore close errors
    }
    try {
      if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
        socket.close();
      }
    } catch {
      // ignore close errors
    }
  };

  const handleFirstChunk = async (chunk: Uint8Array) => {
    const parsed = parseVlessHeader(chunk, expectedUuidBytes);
    if (!parsed || isBlockedHost(parsed.host)) {
      cleanup();
      return;
    }
    try {
      conn = await Deno.connect({ hostname: parsed.host, port: parsed.port, transport: "tcp" });
    } catch {
      cleanup();
      return;
    }

    const writer = conn.writable.getWriter();
    const initialPayload = chunk.subarray(parsed.payloadOffset);
    if (initialPayload.byteLength > 0) {
      await writer.write(initialPayload);
    }
    writer.releaseLock();

    const respHeader = new Uint8Array([parsed.version, 0]);
    if (socket.readyState === WebSocket.OPEN) {
      socket.send(respHeader);
    }

    (async () => {
      try {
        for await (const netChunk of conn!.readable) {
          if (socket.readyState !== WebSocket.OPEN) break;
          socket.send(netChunk);
        }
      } catch {
        // peer closed
      } finally {
        cleanup();
      }
    })();
  };

  let initChain: Promise<void> | null = null;

  socket.onopen = () => {
    if (earlyBytes.byteLength > 0 && !initChain) {
      initChain = handleFirstChunk(earlyBytes);
    }
  };

  socket.onmessage = async (event: MessageEvent) => {
    const data =
      event.data instanceof ArrayBuffer
        ? new Uint8Array(event.data)
        : new Uint8Array(0);
    if (data.byteLength === 0) return;

    if (!initChain) {
      initChain = handleFirstChunk(data);
      await initChain;
      return;
    }
    await initChain;
    if (!conn || closed) return;
    try {
      const writer = conn.writable.getWriter();
      await writer.write(data);
      writer.releaseLock();
    } catch {
      cleanup();
    }
  };

  socket.onerror = cleanup;
  socket.onclose = cleanup;

  return response;
});
