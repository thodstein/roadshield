import { connect } from "cloudflare:sockets";

export interface Env {
  UUID: string;
  PROXY_IP?: string;
}

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const upgradeHeader = request.headers.get("Upgrade");
      if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
        // Обычные HTTP-запросы не выдают наличие прокси
        return new Response("Service status: OK", {
          status: 200,
          headers: { "content-type": "text/plain; charset=utf-8" },
        });
      }

      const configuredUuid = (env.UUID || "").trim().toLowerCase();
      if (!isValidUuid(configuredUuid)) {
        return new Response("Misconfigured server", { status: 500 });
      }

      const url = new URL(request.url);
      const queryProxyIp = url.searchParams.get("proxyip")?.trim();
      const fallbackProxyIp = queryProxyIp || (env.PROXY_IP || "").trim();

      return await handleVlessOverWebSocket(request, configuredUuid, fallbackProxyIp);
    } catch {
      return new Response("Internal error", {
        status: 500,
      });
    }
  },
};

async function handleVlessOverWebSocket(
  request: Request,
  expectedUuid: string,
  fallbackProxyIp: string
): Promise<Response> {
  const webSocketPair = new WebSocketPair();
  const [client, server] = Object.values(webSocketPair);

  server.accept();

  const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
  const readableWsStream = createWebSocketReadableStream(server, earlyDataHeader);

  let remoteSocketWrapper: { value: Socket | null } = { value: null };
  let isDnsUdp = false;
  let udpStreamWrite: ((chunk: Uint8Array) => Promise<void>) | null = null;

  readableWsStream
    .pipeTo(
      new WritableStream<Uint8Array>({
        async write(chunk) {
          if (isDnsUdp && udpStreamWrite) {
            await udpStreamWrite(chunk);
            return;
          }

          if (remoteSocketWrapper.value) {
            const writer = remoteSocketWrapper.value.writable.getWriter();
            await writer.write(chunk);
            writer.releaseLock();
            return;
          }

          const parsed = parseVlessHeader(chunk, expectedUuid);
          if (parsed.hasError) {
            throw new Error(parsed.message);
          }

          const vlessResponseHeader = new Uint8Array([parsed.vlessVersion, 0]);
          const rawClientData = chunk.slice(parsed.rawDataIndex);

          // Поддержка UDP-запросов только для DNS (порт 53)
          if (parsed.isUdp) {
            if (parsed.portRemote !== 53) {
              throw new Error("UDP is only enabled for DNS (port 53)");
            }
            isDnsUdp = true;
            const dnsHandler = await handleUdpDnsOutbound(server, vlessResponseHeader);
            udpStreamWrite = dnsHandler.write;
            await udpStreamWrite(rawClientData);
            return;
          }

          await handleTcpOutbound(
            remoteSocketWrapper,
            parsed.addressRemote,
            parsed.portRemote,
            rawClientData,
            server,
            vlessResponseHeader,
            fallbackProxyIp
          );
        },
        close() {
          closeSocketQuietly(remoteSocketWrapper.value);
        },
        abort() {
          closeSocketQuietly(remoteSocketWrapper.value);
        },
      })
    )
    .catch(() => {
      closeSocketQuietly(remoteSocketWrapper.value);
      safeCloseWebSocket(server);
    });

  return new Response(null, {
    status: 101,
    webSocket: client,
  });
}

async function handleTcpOutbound(
  remoteSocketWrapper: { value: Socket | null },
  addressRemote: string,
  portRemote: number,
  rawClientData: Uint8Array,
  webSocket: WebSocket,
  vlessResponseHeader: Uint8Array,
  fallbackProxyIp: string
): Promise<void> {
  async function connectAndWrite(host: string, port: number): Promise<Socket> {
    const tcpSocket = connect({ hostname: host, port });
    remoteSocketWrapper.value = tcpSocket;
    const writer = tcpSocket.writable.getWriter();
    await writer.write(rawClientData);
    writer.releaseLock();
    return tcpSocket;
  }

  async function retryWithProxyIp(): Promise<void> {
    if (!fallbackProxyIp) {
      safeCloseWebSocket(webSocket);
      return;
    }

    const { host, port } = parseProxyTarget(fallbackProxyIp, portRemote);
    try {
      const proxySocket = await connectAndWrite(host, port);
      proxySocket.closed.catch(() => {}).finally(() => safeCloseWebSocket(webSocket));
      await pipeRemoteToWebSocket(proxySocket, webSocket, vlessResponseHeader, null);
    } catch {
      safeCloseWebSocket(webSocket);
    }
  }

  try {
    const primarySocket = await connectAndWrite(addressRemote, portRemote);
    await pipeRemoteToWebSocket(
      primarySocket,
      webSocket,
      vlessResponseHeader,
      fallbackProxyIp ? retryWithProxyIp : null
    );
  } catch {
    await retryWithProxyIp();
  }
}

async function pipeRemoteToWebSocket(
  remoteSocket: Socket,
  webSocket: WebSocket,
  vlessResponseHeader: Uint8Array,
  retry: (() => Promise<void>) | null
): Promise<void> {
  let hasIncomingData = false;
  let headerSent = false;

  try {
    await remoteSocket.readable.pipeTo(
      new WritableStream<Uint8Array>({
        async write(chunk, controller) {
          hasIncomingData = true;
          if (webSocket.readyState !== WS_READY_STATE_OPEN) {
            controller.error("WebSocket is not open");
            return;
          }

          if (!headerSent) {
            const merged = new Uint8Array(vlessResponseHeader.length + chunk.length);
            merged.set(vlessResponseHeader, 0);
            merged.set(chunk, vlessResponseHeader.length);
            webSocket.send(merged);
            headerSent = true;
          } else {
            webSocket.send(chunk);
          }
        },
      })
    );
  } catch {
    // Если прямое соединение оборвалось без данных (типично для сайтов за Cloudflare) — пробуем ProxyIP
  }

  if (!hasIncomingData && retry) {
    closeSocketQuietly(remoteSocket);
    await retry();
    return;
  }

  safeCloseWebSocket(webSocket);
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
        if (offset + packetLength > chunk.byteLength) break;

        const dnsQuery = chunk.slice(offset, offset + packetLength);
        offset += packetLength;

        const response = await fetch("https://1.1.1.1/dns-query", {
          method: "POST",
          headers: { "content-type": "application/dns-message" },
          body: dnsQuery,
        });

        const dnsResult = new Uint8Array(await response.arrayBuffer());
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

function createWebSocketReadableStream(
  webSocketServer: WebSocket,
  earlyDataHeader: string
): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      webSocketServer.addEventListener("message", (event: MessageEvent) => {
        if (event.data instanceof ArrayBuffer) {
          controller.enqueue(new Uint8Array(event.data));
        } else if (typeof event.data === "string") {
          controller.enqueue(new TextEncoder().encode(event.data));
        }
      });

      webSocketServer.addEventListener("close", () => {
        safeCloseWebSocket(webSocketServer);
        try {
          controller.close();
        } catch {
          // ignore
        }
      });

      webSocketServer.addEventListener("error", (err) => {
        controller.error(err);
      });

      const earlyData = base64UrlToUint8Array(earlyDataHeader);
      if (earlyData && earlyData.byteLength > 0) {
        controller.enqueue(earlyData);
      }
    },
    cancel() {
      safeCloseWebSocket(webSocketServer);
    },
  });
}

interface ParsedVlessHeader {
  hasError: boolean;
  message?: string;
  vlessVersion: number;
  addressRemote: string;
  portRemote: number;
  rawDataIndex: number;
  isUdp: boolean;
}

function parseVlessHeader(buffer: Uint8Array, expectedUuid: string): ParsedVlessHeader {
  const empty: ParsedVlessHeader = {
    hasError: true,
    vlessVersion: 0,
    addressRemote: "",
    portRemote: 0,
    rawDataIndex: 0,
    isUdp: false,
  };

  if (buffer.byteLength < 24) {
    return { ...empty, message: "Invalid VLESS packet length" };
  }

  const version = buffer[0];
  const packetUuid = bytesToUuid(buffer.slice(1, 17));
  if (packetUuid !== expectedUuid) {
    return { ...empty, message: "Invalid UUID" };
  }

  const optLength = buffer[17];
  const commandIndex = 18 + optLength;
  if (commandIndex + 4 > buffer.byteLength) {
    return { ...empty, message: "Malformed VLESS header" };
  }

  const command = buffer[commandIndex];
  const isUdp = command === 2;
  if (command !== 1 && command !== 2) {
    return { ...empty, message: `Unsupported VLESS command: ${command}` };
  }

  const portRemote = (buffer[commandIndex + 1] << 8) | buffer[commandIndex + 2];
  if (portRemote < 1 || portRemote > 65535) {
    return { ...empty, message: "Invalid port" };
  }
  const addressType = buffer[commandIndex + 3];
  let addressIndex = commandIndex + 4;
  let addressRemote = "";

  if (addressType === 1) {
    if (addressIndex + 4 > buffer.byteLength) return { ...empty, message: "Invalid IPv4" };
    addressRemote = Array.from(buffer.slice(addressIndex, addressIndex + 4)).join(".");
    addressIndex += 4;
  } else if (addressType === 2) {
    if (addressIndex >= buffer.byteLength) return { ...empty, message: "Invalid domain length" };
    const domainLength = buffer[addressIndex];
    addressIndex += 1;
    if (domainLength <= 0 || addressIndex + domainLength > buffer.byteLength) {
      return { ...empty, message: "Invalid domain length" };
    }
    addressRemote = new TextDecoder().decode(buffer.slice(addressIndex, addressIndex + domainLength));
    addressIndex += domainLength;
  } else if (addressType === 3) {
    if (addressIndex + 16 > buffer.byteLength) return { ...empty, message: "Invalid IPv6" };
    const view = new DataView(buffer.buffer, buffer.byteOffset + addressIndex, 16);
    const segments: string[] = [];
    for (let i = 0; i < 8; i++) {
      segments.push(view.getUint16(i * 2).toString(16));
    }
    addressRemote = `[${segments.join(":")}]`;
    addressIndex += 16;
  } else {
    return { ...empty, message: `Unknown address type: ${addressType}` };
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

function parseProxyTarget(proxyStr: string, defaultPort: number): { host: string; port: number } {
  if (proxyStr.startsWith("[")) {
    const closeIdx = proxyStr.indexOf("]");
    const host = proxyStr.slice(0, closeIdx + 1);
    const portPart = proxyStr.slice(closeIdx + 2);
    return { host, port: portPart ? Number(portPart) || defaultPort : defaultPort };
  }

  const lastColon = proxyStr.lastIndexOf(":");
  if (lastColon > 0) {
    const host = proxyStr.slice(0, lastColon);
    const port = Number(proxyStr.slice(lastColon + 1));
    if (!Number.isNaN(port) && port > 0 && port <= 65535) {
      return { host, port };
    }
  }
  return { host: proxyStr, port: defaultPort };
}

function bytesToUuid(bytes: Uint8Array): string {
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function isValidUuid(uuid: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uuid);
}

function base64UrlToUint8Array(input: string): Uint8Array | null {
  if (!input) return null;
  try {
    const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), "=");
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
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
