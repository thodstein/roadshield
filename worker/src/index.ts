import { connect } from "cloudflare:sockets";
import {
  MIRROR_ALLOWED_METHODS,
  MIRROR_APK_KEY,
  MIRROR_APK_PATH,
  MIRROR_MANIFEST_KEY,
  MIRROR_MANIFEST_PATH,
  buildApkHeaders,
  buildApkRangeHeaders,
  buildManifestHeaders,
  buildRangeNotSatisfiableHeaders,
  parseRangeHeader,
  sliceByteRange,
} from "./mirror";
import {
  base64UrlToUint8Array,
  extractProxyIpFromRequestUrl,
  isValidUuid,
  isWebSocketUpgradeHeader,
  normalizeUuid,
  parseProxyTarget,
  parseVlessHeader,
  resolveFallbackProxyIps,
} from "./vless";

export interface Env {
  UUID: string;
  PROXY_IP?: string;
  RELEASES?: KVNamespace;
}

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const MAX_WS_MESSAGE_BYTES = 1024 * 1024;
const MAX_DNS_MESSAGE_BYTES = 65535;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      if (url.pathname === MIRROR_MANIFEST_PATH || url.pathname === MIRROR_APK_PATH) {
        return await handleUpdateMirror(request, url.pathname, env);
      }

      const upgradeHeader = request.headers.get("Upgrade");
      if (!isWebSocketUpgradeHeader(upgradeHeader)) {
        // Обычные HTTP-запросы не выдают наличие прокси
        return new Response("Service status: OK", {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      }

      const configuredUuid = normalizeUuid(env.UUID);
      if (!isValidUuid(configuredUuid)) {
        return new Response("Misconfigured server", { status: 500 });
      }

      const fallbackProxyIps = resolveFallbackProxyIps(
        extractProxyIpFromRequestUrl(request.url),
        env.PROXY_IP
      );

      return await handleVlessOverWebSocket(request, configuredUuid, fallbackProxyIps);
    } catch {
      return new Response("Internal error", {
        status: 500,
      });
    }
  },
};

async function handleUpdateMirror(
  request: Request,
  pathname: string,
  env: Env
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response("Method not allowed", {
      status: 405,
      headers: { allow: MIRROR_ALLOWED_METHODS },
    });
  }
  if (!env.RELEASES) {
    return new Response("Updates mirror is not configured", { status: 503 });
  }
  const isManifest = pathname === MIRROR_MANIFEST_PATH;
  const key = isManifest ? MIRROR_MANIFEST_KEY : MIRROR_APK_KEY;

  if (isManifest) {
    const value = await env.RELEASES.get(key, { type: "stream" });
    if (!value) {
      return new Response("Update artifact not found", { status: 404 });
    }
    return new Response(request.method === "HEAD" ? null : value, {
      status: 200,
      headers: buildManifestHeaders(),
    });
  }

  const rangeHeader = request.headers.get("range");
  if (request.method === "GET" && rangeHeader !== null) {
    const buffer = await env.RELEASES.get(key, { type: "arrayBuffer" });
    if (!buffer) {
      return new Response("Update artifact not found", { status: 404 });
    }
    const size = buffer.byteLength;
    const parsed = parseRangeHeader(rangeHeader, size);
    if (parsed.kind === "invalid") {
      return new Response("Range Not Satisfiable", {
        status: 416,
        headers: buildRangeNotSatisfiableHeaders(size),
      });
    }
    if (parsed.kind === "range") {
      const body = sliceByteRange(buffer, parsed.start, parsed.end);
      return new Response(body, {
        status: 206,
        headers: buildApkRangeHeaders(parsed.start, parsed.end, size),
      });
    }
    return new Response(buffer, {
      status: 200,
      headers: buildApkHeaders(),
    });
  }

  const value = await env.RELEASES.get(key, { type: "stream" });
  if (!value) {
    return new Response("Update artifact not found", { status: 404 });
  }
  return new Response(request.method === "HEAD" ? null : value, {
    status: 200,
    headers: buildApkHeaders(),
  });
}

interface RemoteState {
  webSocket: WebSocket;
  vlessResponseHeader: Uint8Array;
  fallbackProxyIps: string[];
  fallbackIndex: number;
  fallbackPort: number;
  socket: Socket | null;
  writer: WritableStreamDefaultWriter<Uint8Array> | null;
  closed: boolean;
  headerSent: boolean;
  buffered: Uint8Array[];
  bufferedBytes: number;
}

const MAX_RETRY_BUFFER_BYTES = 64 * 1024;

function concatBuffered(chunks: Uint8Array[], total: number): Uint8Array {
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

function bufferForRetry(remote: RemoteState, chunk: Uint8Array): void {
  if (remote.headerSent || remote.bufferedBytes >= MAX_RETRY_BUFFER_BYTES) return;
  const remaining = MAX_RETRY_BUFFER_BYTES - remote.bufferedBytes;
  if (chunk.byteLength <= remaining) {
    remote.buffered.push(chunk);
    remote.bufferedBytes += chunk.byteLength;
  } else if (remaining > 0) {
    const part = chunk.slice(0, remaining);
    remote.buffered.push(part);
    remote.bufferedBytes += part.byteLength;
  }
}

async function closeRemoteQuietly(remote: RemoteState): Promise<void> {
  const writer = remote.writer;
  remote.writer = null;
  if (writer) {
    try {
      writer.releaseLock();
    } catch {
      // ignore
    }
  }
  closeSocketQuietly(remote.socket);
  remote.socket = null;
}

async function openRemote(
  remote: RemoteState,
  host: string,
  port: number,
  initialData: Uint8Array
): Promise<boolean> {
  let connectTimer: ReturnType<typeof setTimeout> | null = null;
  try {
    const socket = connect({ hostname: host, port });
    const writer = socket.writable.getWriter();
    remote.socket = socket;
    remote.writer = writer;
    remote.headerSent = false;
    await Promise.race([
      socket.opened,
      new Promise<never>((_, reject) => {
        connectTimer = setTimeout(() => reject(new Error("connect timeout")), 3500);
      }),
    ]);
    if (initialData.byteLength > 0) {
      await writer.write(initialData);
    }
    return true;
  } catch {
    await closeRemoteQuietly(remote);
    return false;
  } finally {
    if (connectTimer !== null) {
      clearTimeout(connectTimer);
    }
  }
}

async function openNextFallback(remote: RemoteState): Promise<boolean> {
  const retryPayload = concatBuffered(remote.buffered, remote.bufferedBytes);
  while (remote.fallbackIndex < remote.fallbackProxyIps.length) {
    const candidate = remote.fallbackProxyIps[remote.fallbackIndex++];
    const target = parseProxyTarget(candidate, remote.fallbackPort);
    if (!target) continue;
    await closeRemoteQuietly(remote);
    if (await openRemote(remote, target.host, target.port, retryPayload)) {
      return true;
    }
  }
  return false;
}

async function startRemotePipe(remote: RemoteState): Promise<void> {
  const socket = remote.socket;
  if (!socket) return;
  let hasIncomingData = false;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  const hasMoreFallbacks = remote.fallbackIndex < remote.fallbackProxyIps.length;
  if (hasMoreFallbacks) {
    retryTimer = setTimeout(() => {
      if (hasIncomingData) return;
      try {
        remote.socket?.close();
      } catch {
        // ignore
      }
    }, 4000);
  }
  try {
    await socket.readable.pipeTo(
      new WritableStream<Uint8Array>({
        async write(chunk, controller) {
          hasIncomingData = true;
          if (retryTimer !== null) {
            clearTimeout(retryTimer);
            retryTimer = null;
          }
          remote.buffered = [];
          remote.bufferedBytes = 0;
          if (remote.webSocket.readyState !== WS_READY_STATE_OPEN) {
            controller.error(new Error("WebSocket is not open"));
            return;
          }
          if (!remote.headerSent) {
            const merged = new Uint8Array(remote.vlessResponseHeader.length + chunk.length);
            merged.set(remote.vlessResponseHeader, 0);
            merged.set(chunk, remote.vlessResponseHeader.length);
            remote.webSocket.send(merged);
            remote.headerSent = true;
          } else {
            remote.webSocket.send(chunk);
          }
        },
      })
    );
  } catch {
    // fall through to ProxyIP fallback / close
  } finally {
    if (retryTimer !== null) {
      clearTimeout(retryTimer);
    }
  }

  if (!hasIncomingData && !remote.closed && (await openNextFallback(remote))) {
    await startRemotePipe(remote);
    return;
  }

  remote.closed = true;
  await closeRemoteQuietly(remote);
  safeCloseWebSocket(remote.webSocket);
}

async function handleVlessOverWebSocket(
  request: Request,
  expectedUuid: string,
  fallbackProxyIps: string[]
): Promise<Response> {
  const webSocketPair = new WebSocketPair();
  const [client, server] = Object.values(webSocketPair);
  server.accept();

  const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
  const readableWsStream = createWebSocketReadableStream(server, earlyDataHeader);

  let isDnsUdp = false;
  let udpStreamWrite: ((chunk: Uint8Array) => Promise<void>) | null = null;
  let remote: RemoteState | null = null;

  readableWsStream
    .pipeTo(
      new WritableStream<Uint8Array>({
        async write(chunk) {
          if (isDnsUdp && udpStreamWrite) {
            await udpStreamWrite(chunk);
            return;
          }

          if (remote) {
            if (remote.closed) return;
            bufferForRetry(remote, chunk);
            const writer = remote.writer;
            if (writer) {
              try {
                await writer.write(chunk);
              } catch {
                remote.closed = true;
                await closeRemoteQuietly(remote);
                safeCloseWebSocket(server);
              }
            }
            return;
          }

          const parsed = parseVlessHeader(chunk, expectedUuid);
          if (parsed.hasError) {
            throw new Error(parsed.message || "Invalid VLESS packet");
          }

          const vlessResponseHeader = new Uint8Array([parsed.vlessVersion, 0]);
          const rawClientData = chunk.slice(parsed.rawDataIndex);

          if (parsed.isUdp) {
            if (parsed.portRemote !== 53) {
              throw new Error("UDP is only enabled for DNS (port 53)");
            }
            isDnsUdp = true;
            const dnsHandler = await handleUdpDnsOutbound(server, vlessResponseHeader);
            udpStreamWrite = dnsHandler.write;
            if (rawClientData.byteLength > 0) {
              await udpStreamWrite(rawClientData);
            }
            return;
          }

          remote = {
            webSocket: server,
            vlessResponseHeader,
            fallbackProxyIps,
            fallbackIndex: 0,
            fallbackPort: parsed.portRemote,
            socket: null,
            writer: null,
            closed: false,
            headerSent: false,
            buffered: [],
            bufferedBytes: 0,
          };
          if (rawClientData.byteLength > 0) {
            bufferForRetry(remote, rawClientData);
          }

          let connected = await openRemote(remote, parsed.addressRemote, parsed.portRemote, rawClientData);
          if (!connected) {
            connected = await openNextFallback(remote);
          }
          if (!connected || !remote.socket) {
            await closeRemoteQuietly(remote);
            remote.closed = true;
            remote.socket = null;
            safeCloseWebSocket(server);
            return;
          }
          void startRemotePipe(remote);
        },
        close() {
          if (remote) {
            remote.closed = true;
            void closeRemoteQuietly(remote);
          }
        },
        abort() {
          if (remote) {
            remote.closed = true;
            void closeRemoteQuietly(remote);
          }
        },
      })
    )
    .catch(() => {
      if (remote) {
        remote.closed = true;
        void closeRemoteQuietly(remote);
        remote.socket = null;
      }
      safeCloseWebSocket(server);
    });

  return new Response(null, {
    status: 101,
    webSocket: client,
  });
}
async function resolveDnsOverHttps(dnsQuery: Uint8Array): Promise<Uint8Array | null> {
  const response = await fetch("https://1.1.1.1/dns-query", {
    method: "POST",
    headers: { "content-type": "application/dns-message" },
    body: dnsQuery,
  });
  if (!response.ok) return null;

  const contentType = response.headers.get("content-type");
  if (contentType && !contentType.toLowerCase().includes("application/dns-message")) {
    return null;
  }

  const contentLength = response.headers.get("content-length");
  if (contentLength !== null) {
    const declaredLength = Number(contentLength);
    if (
      !Number.isFinite(declaredLength) ||
      declaredLength <= 0 ||
      declaredLength > MAX_DNS_MESSAGE_BYTES
    ) {
      return null;
    }
  }

  const buffer = await response.arrayBuffer();
  if (buffer.byteLength === 0 || buffer.byteLength > MAX_DNS_MESSAGE_BYTES) {
    return null;
  }
  return new Uint8Array(buffer);
}

async function handleUdpDnsOutbound(
  webSocket: WebSocket,
  vlessResponseHeader: Uint8Array
): Promise<{ write: (chunk: Uint8Array) => Promise<void> }> {
  let headerSent = false;

  return {
    async write(chunk: Uint8Array) {
      let offset = 0;
      while (offset + 2 <= chunk.byteLength) {
        const packetLength = (chunk[offset] << 8) | chunk[offset + 1];
        offset += 2;
        if (packetLength === 0) continue;
        if (offset + packetLength > chunk.byteLength) break;

        const dnsQuery = chunk.slice(offset, offset + packetLength);
        offset += packetLength;

        const dnsResult = await resolveDnsOverHttps(dnsQuery);
        if (!dnsResult) {
          throw new Error("DNS query failed");
        }

        const lengthPrefix = new Uint8Array([(dnsResult.byteLength >> 8) & 0xff, dnsResult.byteLength & 0xff]);

        if (webSocket.readyState === WS_READY_STATE_OPEN) {
          if (!headerSent) {
            const payload = new Uint8Array(
              vlessResponseHeader.length + lengthPrefix.length + dnsResult.length
            );
            payload.set(vlessResponseHeader, 0);
            payload.set(lengthPrefix, vlessResponseHeader.length);
            payload.set(dnsResult, vlessResponseHeader.length + lengthPrefix.length);
            webSocket.send(payload);
            headerSent = true;
          } else {
            const payload = new Uint8Array(lengthPrefix.length + dnsResult.length);
            payload.set(lengthPrefix, 0);
            payload.set(dnsResult, lengthPrefix.length);
            webSocket.send(payload);
          }
        }
      }
    },
  };
}

function messageDataToBytes(data: unknown): Uint8Array | null {
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (typeof data === "string") {
    return new TextEncoder().encode(data);
  }
  return null;
}

function createWebSocketReadableStream(
  webSocketServer: WebSocket,
  earlyDataHeader: string
): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      let streamDone = false;

      const enqueue = (bytes: Uint8Array): void => {
        if (streamDone) return;
        try {
          controller.enqueue(bytes);
        } catch {
          streamDone = true;
        }
      };

      webSocketServer.addEventListener("message", (event: MessageEvent) => {
        const bytes = messageDataToBytes(event.data);
        if (!bytes) return;
        if (bytes.byteLength > MAX_WS_MESSAGE_BYTES) {
          streamDone = true;
          try {
            controller.error(new Error("WebSocket message too large"));
          } catch {
            // ignore
          }
          return;
        }
        enqueue(bytes);
      });

      webSocketServer.addEventListener("close", () => {
        safeCloseWebSocket(webSocketServer);
        streamDone = true;
        try {
          controller.close();
        } catch {
          // ignore
        }
      });

      webSocketServer.addEventListener("error", (err) => {
        streamDone = true;
        try {
          controller.error(err);
        } catch {
          // ignore
        }
      });

      const earlyData = base64UrlToUint8Array(earlyDataHeader);
      if (earlyData && earlyData.byteLength > 0) {
        enqueue(earlyData);
      }
    },
    cancel() {
      safeCloseWebSocket(webSocketServer);
    },
  });
}

function safeCloseWebSocket(ws: WebSocket): void {
  try {
    if (ws.readyState === WS_READY_STATE_OPEN || ws.readyState === WS_READY_STATE_CLOSING) {
      ws.close();
    }
  } catch {
    // ignore
  }
}

function closeSocketQuietly(socket: Socket | null): void {
  try {
    socket?.close();
  } catch {
    // ignore
  }
}
