import test from "node:test";
import assert from "node:assert/strict";

import {
  base64UrlToUint8Array,
  bytesToUuid,
  constantTimeEqual,
  extractProxyIpFromRequestUrl,
  isValidUuid,
  isWebSocketUpgradeHeader,
  normalizeUuid,
  parseProxyTarget,
  parseVlessHeader,
  resolveFallbackProxyIp,
  resolveFallbackProxyIps,
  MAX_DOMAIN_LENGTH,
  MAX_EARLY_DATA_BYTES,
  MAX_EARLY_DATA_HEADER_LENGTH,
  MAX_FALLBACK_PROXY_IPS,
  MAX_PROXY_TARGET_LENGTH,
} from "../src/vless.ts";

const TEST_UUID = "00112233-4455-6677-8899-aabbccddeeff";
const TEST_UUID_BYTES = Uint8Array.from([
  0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
]);

function asciiBytes(text) {
  return Uint8Array.from(text, (ch) => ch.charCodeAt(0));
}

function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function buildVlessHeader(options = {}) {
  const {
    version = 0,
    uuidBytes = TEST_UUID_BYTES,
    optBytes = new Uint8Array(0),
    command = 1,
    port = 443,
    addressType = 1,
    addressBytes = Uint8Array.from([1, 2, 3, 4]),
    payload = new Uint8Array(0),
  } = options;
  const optLength = options.optLength ?? optBytes.byteLength;
  return concatBytes(
    Uint8Array.from([
      version,
      ...uuidBytes,
      optLength,
      ...optBytes,
      command,
      (port >> 8) & 0xff,
      port & 0xff,
      addressType,
      ...addressBytes,
    ]),
    payload
  );
}

function buildDomainAddress(domain) {
  const domainBytes = asciiBytes(domain);
  return concatBytes(Uint8Array.from([domainBytes.byteLength]), domainBytes);
}

const IPV6_BYTES = Uint8Array.from([
  0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
]);

test("UUID normalization, validation and constant-time comparison", () => {
  assert.equal(normalizeUuid(`  ${TEST_UUID.toUpperCase()}  `), TEST_UUID);
  assert.equal(normalizeUuid(undefined), "");
  assert.equal(normalizeUuid(null), "");
  assert.equal(normalizeUuid(""), "");

  assert.equal(isValidUuid(TEST_UUID), true);
  assert.equal(isValidUuid(TEST_UUID.toUpperCase()), false);
  assert.equal(isValidUuid(""), false);
  assert.equal(isValidUuid("00112233-4455-6677-8899-aabbccddeef"), false);
  assert.equal(isValidUuid("00112233445566778899aabbccddeeff"), false);
  assert.equal(isValidUuid("00112233-4455-6677-8899-aabbccddeefg"), false);
  assert.equal(isValidUuid("00112233-4455-6677-8899-aabbccddeeff0"), false);
  assert.equal(isValidUuid(" 00112233-4455-6677-8899-aabbccddeeff"), false);

  assert.equal(bytesToUuid(TEST_UUID_BYTES), TEST_UUID);
  assert.equal(bytesToUuid(TEST_UUID_BYTES.subarray(0, 15)), "");
  assert.equal(bytesToUuid(new Uint8Array(0)), "");

  assert.equal(constantTimeEqual(TEST_UUID, TEST_UUID), true);
  assert.equal(constantTimeEqual("", ""), true);
  assert.equal(constantTimeEqual(TEST_UUID, `${TEST_UUID.slice(0, -1)}0`), false);
  assert.equal(constantTimeEqual(TEST_UUID, TEST_UUID.slice(0, -1)), false);
  assert.equal(constantTimeEqual("abc", "abd"), false);
});

test("parseVlessHeader: TCP IPv4 with optional addons and payload", () => {
  const payload = Uint8Array.from([0xde, 0xad, 0xbe, 0xef]);
  const header = buildVlessHeader({ port: 443, payload });
  const parsed = parseVlessHeader(header, TEST_UUID);

  assert.equal(parsed.hasError, false);
  assert.equal(parsed.vlessVersion, 0);
  assert.equal(parsed.addressRemote, "1.2.3.4");
  assert.equal(parsed.portRemote, 443);
  assert.equal(parsed.rawDataIndex, 26);
  assert.equal(parsed.isUdp, false);
  assert.deepEqual(Array.from(header.slice(parsed.rawDataIndex)), [0xde, 0xad, 0xbe, 0xef]);

  const withOpts = buildVlessHeader({
    optBytes: Uint8Array.from([0x01, 0x02, 0x03]),
    port: 65535,
    payload,
  });
  const parsedOpts = parseVlessHeader(withOpts, TEST_UUID);
  assert.equal(parsedOpts.hasError, false);
  assert.equal(parsedOpts.portRemote, 65535);
  assert.equal(parsedOpts.rawDataIndex, 29);
  assert.equal(parsedOpts.addressRemote, "1.2.3.4");
});

test("parseVlessHeader: UDP DNS and command validation", () => {
  const udpHeader = buildVlessHeader({ command: 2, port: 53 });
  const udp = parseVlessHeader(udpHeader, TEST_UUID);
  assert.equal(udp.hasError, false);
  assert.equal(udp.isUdp, true);
  assert.equal(udp.portRemote, 53);

  const udpOtherPort = parseVlessHeader(buildVlessHeader({ command: 2, port: 123 }), TEST_UUID);
  assert.equal(udpOtherPort.hasError, false);
  assert.equal(udpOtherPort.isUdp, true);
  assert.equal(udpOtherPort.portRemote, 123);

  for (const command of [0, 3, 255]) {
    const parsed = parseVlessHeader(buildVlessHeader({ command }), TEST_UUID);
    assert.equal(parsed.hasError, true, `command ${command} must be rejected`);
  }
});

test("parseVlessHeader: IPv4, domain and IPv6 address types", () => {
  const ipv4 = parseVlessHeader(buildVlessHeader({ addressType: 1, addressBytes: [8, 8, 8, 8] }), TEST_UUID);
  assert.equal(ipv4.hasError, false);
  assert.equal(ipv4.addressRemote, "8.8.8.8");

  const domainHeader = buildVlessHeader({
    addressType: 2,
    addressBytes: buildDomainAddress("example.com"),
    payload: Uint8Array.from([0x01]),
  });
  const domain = parseVlessHeader(domainHeader, TEST_UUID);
  assert.equal(domain.hasError, false);
  assert.equal(domain.addressRemote, "example.com");
  assert.equal(domain.rawDataIndex, 22 + 1 + "example.com".length);

  const ipv6Header = buildVlessHeader({
    addressType: 3,
    addressBytes: IPV6_BYTES,
    payload: Uint8Array.from([0xaa, 0xbb]),
  });
  const ipv6 = parseVlessHeader(ipv6Header, TEST_UUID);
  assert.equal(ipv6.hasError, false);
  assert.equal(ipv6.addressRemote, "[2001:db8:0:0:0:0:0:1]");
  assert.equal(ipv6.rawDataIndex, 22 + 16);
  assert.deepEqual(Array.from(ipv6Header.slice(ipv6.rawDataIndex)), [0xaa, 0xbb]);

  // IPv6 header placed at a non-zero byteOffset inside a larger ArrayBuffer.
  const padded = concatBytes(Uint8Array.from([0xaa, 0xbb]), ipv6Header, Uint8Array.from([0xcc]));
  const subview = padded.subarray(2, 2 + ipv6Header.byteLength);
  const ipv6Sub = parseVlessHeader(subview, TEST_UUID);
  assert.equal(ipv6Sub.hasError, false);
  assert.equal(ipv6Sub.addressRemote, "[2001:db8:0:0:0:0:0:1]");
  assert.equal(ipv6Sub.rawDataIndex, 38);
});

test("parseVlessHeader: version, UUID and expected UUID validation", () => {
  const wrongUuid = TEST_UUID_BYTES.slice();
  wrongUuid[15] ^= 0x01;
  const wrongUuidHeader = buildVlessHeader({ uuidBytes: wrongUuid });
  assert.equal(parseVlessHeader(wrongUuidHeader, TEST_UUID).hasError, true);

  const uppercaseHeader = buildVlessHeader({});
  const uppercaseExpected = parseVlessHeader(uppercaseHeader, ` ${TEST_UUID.toUpperCase()} `);
  assert.equal(uppercaseExpected.hasError, false);

  assert.equal(parseVlessHeader(buildVlessHeader({}), "").hasError, true);
  assert.equal(parseVlessHeader(buildVlessHeader({}), "not-a-uuid").hasError, true);

  for (const version of [1, 2, 255]) {
    const parsed = parseVlessHeader(buildVlessHeader({ version }), TEST_UUID);
    assert.equal(parsed.hasError, true, `version ${version} must be rejected`);
  }
});

test("parseVlessHeader: port and address type bounds", () => {
  for (const port of [0, 1, 53, 443, 65535]) {
    const parsed = parseVlessHeader(buildVlessHeader({ port }), TEST_UUID);
    if (port === 0) {
      assert.equal(parsed.hasError, true);
    } else {
      assert.equal(parsed.hasError, false, `port ${port} must be accepted`);
      assert.equal(parsed.portRemote, port);
    }
  }

  for (const addressType of [0, 4, 5, 255]) {
    const parsed = parseVlessHeader(buildVlessHeader({ addressType }), TEST_UUID);
    assert.equal(parsed.hasError, true, `address type ${addressType} must be rejected`);
  }
});

test("parseVlessHeader: truncated buffers and malformed lengths", () => {
  assert.equal(parseVlessHeader(new Uint8Array(0), TEST_UUID).hasError, true);

  const ipv4Header = buildVlessHeader({});
  for (let len = 0; len < ipv4Header.byteLength; len++) {
    assert.equal(
      parseVlessHeader(ipv4Header.subarray(0, len), TEST_UUID).hasError,
      true,
      `IPv4 header prefix of ${len} bytes must be rejected`
    );
  }

  const ipv6Header = buildVlessHeader({ addressType: 3, addressBytes: IPV6_BYTES });
  for (let len = 0; len < ipv6Header.byteLength; len++) {
    assert.equal(
      parseVlessHeader(ipv6Header.subarray(0, len), TEST_UUID).hasError,
      true,
      `IPv6 header prefix of ${len} bytes must be rejected`
    );
  }

  // optLength pushes the command past the buffer end.
  const hugeOpt = Uint8Array.from([0, ...TEST_UUID_BYTES, 255, 1, 0x01, 0xbb, 1, 1, 2, 3, 4]);
  assert.equal(parseVlessHeader(hugeOpt, TEST_UUID).hasError, true);

  // optLength points at a truncated command/port/address-type block.
  const truncatedAfterOpt = concatBytes(
    Uint8Array.from([0, ...TEST_UUID_BYTES, 3, 0, 0, 0, 1, 0x01, 0xbb, 1]),
    Uint8Array.from([1, 2, 3])
  );
  assert.equal(parseVlessHeader(truncatedAfterOpt, TEST_UUID).hasError, true);

  // Domain length 0.
  const zeroDomain = concatBytes(buildVlessHeader({ addressType: 2, addressBytes: Uint8Array.from([0]) }), Uint8Array.from([0]));
  assert.equal(parseVlessHeader(zeroDomain, TEST_UUID).hasError, true);

  // Domain length larger than remaining bytes.
  const truncatedDomain = buildVlessHeader({ addressType: 2, addressBytes: Uint8Array.from([5, 0x61, 0x62, 0x63]) });
  assert.equal(parseVlessHeader(truncatedDomain, TEST_UUID).hasError, true);

  // Domain length above the protocol limit (254/255) is rejected.
  for (const length of [MAX_DOMAIN_LENGTH + 1, 255]) {
    const overlongDomain = concatBytes(
      buildVlessHeader({ addressType: 2, addressBytes: Uint8Array.from([length]) }),
      new Uint8Array(300).fill(0x61)
    );
    assert.equal(parseVlessHeader(overlongDomain, TEST_UUID).hasError, true);
  }

  // Maximum allowed domain length (253) is accepted.
  const maxDomain = "a".repeat(MAX_DOMAIN_LENGTH);
  const maxDomainHeader = buildVlessHeader({
    addressType: 2,
    addressBytes: buildDomainAddress(maxDomain),
  });
  const parsedMaxDomain = parseVlessHeader(maxDomainHeader, TEST_UUID);
  assert.equal(parsedMaxDomain.hasError, false);
  assert.equal(parsedMaxDomain.addressRemote, maxDomain);
  assert.equal(parsedMaxDomain.rawDataIndex, 23 + MAX_DOMAIN_LENGTH);

  // Domain containing control characters is rejected.
  const controlDomain = buildVlessHeader({
    addressType: 2,
    addressBytes: Uint8Array.from([5, 0x61, 0x0a, 0x62, 0x63, 0x64]),
  });
  assert.equal(parseVlessHeader(controlDomain, TEST_UUID).hasError, true);

  // Single-character domain at the 24-byte minimum buffer boundary.
  const minDomain = concatBytes(buildVlessHeader({ addressType: 2, addressBytes: Uint8Array.from([1]) }), Uint8Array.from([0x61]));
  assert.equal(minDomain.byteLength, 24);
  const parsedMinDomain = parseVlessHeader(minDomain, TEST_UUID);
  assert.equal(parsedMinDomain.hasError, false);
  assert.equal(parsedMinDomain.addressRemote, "a");
  assert.equal(parsedMinDomain.rawDataIndex, 24);

  // 23-byte buffer is below the minimum.
  assert.equal(parseVlessHeader(minDomain.subarray(0, 23), TEST_UUID).hasError, true);
});

test("parseProxyTarget: host, host:port and bracketed IPv6", () => {
  assert.deepEqual(parseProxyTarget("host.example", 443), { host: "host.example", port: 443 });
  assert.deepEqual(parseProxyTarget("host.example:8443", 443), { host: "host.example", port: 8443 });
  assert.deepEqual(parseProxyTarget("1.2.3.4:2053", 443), { host: "1.2.3.4", port: 2053 });
  assert.deepEqual(parseProxyTarget("  host.example:8080  ", 443), { host: "host.example", port: 8080 });
  assert.deepEqual(parseProxyTarget("[2001:db8::1]", 443), { host: "[2001:db8::1]", port: 443 });
  assert.deepEqual(parseProxyTarget("[2001:db8::1]:8443", 443), { host: "[2001:db8::1]", port: 8443 });
  assert.deepEqual(parseProxyTarget(" [::ffff:192.0.2.1]:2053 ", 443), {
    host: "[::ffff:192.0.2.1]",
    port: 2053,
  });
  assert.deepEqual(parseProxyTarget("host.example:443", 443), { host: "host.example", port: 443 });
});

test("parseProxyTarget: rejects malformed targets", () => {
  const invalidInputs = [
    "",
    "   ",
    ":443",
    "host.example:",
    "host.example:0",
    "host.example:65536",
    "host.example:abc",
    "host.example:000443",
    "host.example:-1",
    "host.example:+443",
    "host.example:443:extra",
    "2001:db8::1",
    "2001:db8::1:443",
    "[2001:db8::1",
    "[2001:db8::1]x",
    "[2001:db8::1]:",
    "[2001:db8::1]:0",
    "[2001:db8::1]:70000",
    "[2001:db8::1]:abc",
    "[]",
    "[::1]:443:extra",
    "[not-ipv6]",
    "bad host:443",
    "host.example/path:443",
    "user@host.example:443",
    "host[1]:443",
    "a".repeat(254),
    "a".repeat(MAX_PROXY_TARGET_LENGTH + 1),
  ];

  for (const input of invalidInputs) {
    assert.equal(parseProxyTarget(input, 443), null, `must reject "${input}"`);
  }

  assert.equal(parseProxyTarget("host.example", 0), null);
  assert.equal(parseProxyTarget("host.example", 65536), null);
  assert.equal(parseProxyTarget("host.example", 443.5), null);
});

test("extractProxyIpFromRequestUrl: query and sing-box encoded-path forms", () => {
  assert.equal(
    extractProxyIpFromRequestUrl("https://worker.example/?ed=2048&proxyip=proxy.example:443"),
    "proxy.example:443",
  );
  assert.equal(
    extractProxyIpFromRequestUrl(
      "https://worker.example/%3Fed=2048&proxyip=proxyip.cmliussss.net:443",
    ),
    "proxyip.cmliussss.net:443",
  );
  assert.equal(
    extractProxyIpFromRequestUrl("https://worker.example/?proxyip=proxy.example"),
    "proxy.example",
  );
  assert.equal(extractProxyIpFromRequestUrl("https://worker.example/"), null);
  assert.equal(extractProxyIpFromRequestUrl("https://worker.example/%3Fed=2048"), null);
  assert.equal(extractProxyIpFromRequestUrl("https://worker.example/%E0%A4%A"), null);
  assert.equal(extractProxyIpFromRequestUrl("not a url"), null);
  assert.equal(extractProxyIpFromRequestUrl(null), null);
});

test("resolveFallbackProxyIps: comma list, dedup, filtering and limit", () => {
  assert.deepEqual(
    resolveFallbackProxyIps(
      "a.example:443, bad host, b.example, A.EXAMPLE:443, c.example:8443",
      "d.example:443, e.example:443, f.example:443",
    ),
    ["a.example:443", "b.example", "c.example:8443", "d.example:443", "e.example:443"],
  );
  assert.equal(MAX_FALLBACK_PROXY_IPS, 5);
  assert.deepEqual(resolveFallbackProxyIps("", "env1.example:443, env2.example:443"), [
    "env1.example:443",
    "env2.example:443",
  ]);
  assert.deepEqual(resolveFallbackProxyIps(null, undefined), []);
  assert.deepEqual(resolveFallbackProxyIps("bad:0, also bad, :443", "valid.example:443"), [
    "valid.example:443",
  ]);
});

test("resolveFallbackProxyIp: query overrides env only when valid", () => {
  assert.equal(resolveFallbackProxyIp("proxy.example:8443", "env.example:443"), "proxy.example:8443");
  assert.equal(resolveFallbackProxyIp("  proxy.example:8443  ", "env.example:443"), "proxy.example:8443");
  assert.equal(resolveFallbackProxyIp("proxy.example", "env.example:443"), "proxy.example");
  assert.equal(resolveFallbackProxyIp("bad host", "env.example:443"), "env.example:443");
  assert.equal(resolveFallbackProxyIp("proxy.example:99999", "env.example:443"), "env.example:443");
  assert.equal(resolveFallbackProxyIp("", " env.example:443 "), "env.example:443");
  assert.equal(resolveFallbackProxyIp(null, "env.example:443"), "env.example:443");
  assert.equal(resolveFallbackProxyIp(undefined, undefined), "");
  assert.equal(resolveFallbackProxyIp("bad:port", "also bad"), "");
  assert.equal(resolveFallbackProxyIp("a".repeat(MAX_PROXY_TARGET_LENGTH + 1), "env.example:443"), "env.example:443");
  assert.equal(resolveFallbackProxyIp("", "a".repeat(MAX_PROXY_TARGET_LENGTH + 1)), "");
});

test("isWebSocketUpgradeHeader: case-insensitive websocket detection", () => {
  assert.equal(isWebSocketUpgradeHeader("websocket"), true);
  assert.equal(isWebSocketUpgradeHeader("WebSocket"), true);
  assert.equal(isWebSocketUpgradeHeader("  websocket  "), true);

  assert.equal(isWebSocketUpgradeHeader(null), false);
  assert.equal(isWebSocketUpgradeHeader(undefined), false);
  assert.equal(isWebSocketUpgradeHeader(""), false);
  assert.equal(isWebSocketUpgradeHeader("h2c"), false);
  assert.equal(isWebSocketUpgradeHeader("websocket2"), false);
  assert.equal(isWebSocketUpgradeHeader("websocket, h2c"), false);
});

test("base64UrlToUint8Array: valid, padded and URL-safe inputs", () => {
  assert.deepEqual(Array.from(base64UrlToUint8Array("AQIDBA")), [1, 2, 3, 4]);
  assert.deepEqual(Array.from(base64UrlToUint8Array("AQIDBA==")), [1, 2, 3, 4]);

  const urlSafeBytes = Uint8Array.from([0xfb, 0xff, 0xfe, 0x01]);
  const encodedUrlSafe = Buffer.from(urlSafeBytes).toString("base64url");
  assert.match(encodedUrlSafe, /[-_]/);
  assert.deepEqual(Array.from(base64UrlToUint8Array(encodedUrlSafe)), Array.from(urlSafeBytes));

  assert.deepEqual(Array.from(base64UrlToUint8Array("  AQIDBA  ")), [1, 2, 3, 4]);
});

test("base64UrlToUint8Array: rejects malformed and oversized early data", () => {
  assert.equal(base64UrlToUint8Array(""), null);
  assert.equal(base64UrlToUint8Array("   "), null);
  assert.equal(base64UrlToUint8Array("AQID!A"), null);
  assert.equal(base64UrlToUint8Array("AQID BA"), null);
  assert.equal(base64UrlToUint8Array("AAAAA"), null);
  assert.equal(base64UrlToUint8Array("A==="), null);
  assert.equal(base64UrlToUint8Array("AQIDBA="), null);
  assert.equal(base64UrlToUint8Array("===="), null);

  const maxPayload = new Uint8Array(MAX_EARLY_DATA_BYTES).fill(0x41);
  const maxEncoded = Buffer.from(maxPayload).toString("base64url");
  assert.ok(maxEncoded.length < MAX_EARLY_DATA_HEADER_LENGTH);
  const decodedMax = base64UrlToUint8Array(maxEncoded);
  assert.ok(decodedMax);
  assert.equal(decodedMax.byteLength, MAX_EARLY_DATA_BYTES);

  const overPayload = new Uint8Array(MAX_EARLY_DATA_BYTES + 1).fill(0x41);
  const overEncoded = Buffer.from(overPayload).toString("base64url");
  assert.equal(base64UrlToUint8Array(overEncoded), null);

  assert.equal(base64UrlToUint8Array("A".repeat(MAX_EARLY_DATA_HEADER_LENGTH + 1), 100000), null);
  assert.equal(base64UrlToUint8Array("AQIDBA", -1), null);
  assert.equal(base64UrlToUint8Array("AQIDBA", 1.5), null);
  assert.equal(base64UrlToUint8Array("AQIDBA", 3), null);
  assert.deepEqual(Array.from(base64UrlToUint8Array("AQIDBA", 4)), [1, 2, 3, 4]);
});
