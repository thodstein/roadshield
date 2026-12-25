import test from "node:test";
import assert from "node:assert/strict";

import {
  MAX_RANGE_HEADER_LENGTH,
  MIRROR_ALLOWED_METHODS,
  MIRROR_APK_CACHE_CONTROL,
  MIRROR_APK_CONTENT_DISPOSITION,
  MIRROR_APK_CONTENT_TYPE,
  MIRROR_APK_KEY,
  MIRROR_APK_PATH,
  MIRROR_MANIFEST_CACHE_CONTROL,
  MIRROR_MANIFEST_CONTENT_TYPE,
  MIRROR_MANIFEST_KEY,
  MIRROR_MANIFEST_PATH,
  buildApkHeaders,
  buildApkRangeHeaders,
  buildManifestHeaders,
  buildRangeNotSatisfiableHeaders,
  parseRangeHeader,
  sliceByteRange,
} from "../src/mirror.ts";

function bytes(...values) {
  return new Uint8Array(values).buffer;
}

test("mirror constants match the update mirror contract", () => {
  assert.equal(MIRROR_MANIFEST_PATH, "/updates/latest.json");
  assert.equal(MIRROR_APK_PATH, "/updates/roadshield.apk");
  assert.equal(MIRROR_MANIFEST_KEY, "updates/latest.json");
  assert.equal(MIRROR_APK_KEY, "updates/roadshield.apk");
  assert.equal(MIRROR_ALLOWED_METHODS, "GET, HEAD");
  assert.equal(MIRROR_MANIFEST_CONTENT_TYPE, "application/json; charset=utf-8");
  assert.equal(MIRROR_APK_CONTENT_TYPE, "application/vnd.android.package-archive");
  assert.equal(MIRROR_MANIFEST_CACHE_CONTROL, "no-store");
  assert.equal(MIRROR_APK_CACHE_CONTROL, "public, max-age=300");
  assert.equal(MIRROR_APK_CONTENT_DISPOSITION, 'attachment; filename="roadshield.apk"');
  assert.equal(MAX_RANGE_HEADER_LENGTH, 128);
});

test("parseRangeHeader: absent Range header means full response", () => {
  assert.deepEqual(parseRangeHeader(null, 1000), { kind: "none" });
  assert.deepEqual(parseRangeHeader(undefined, 1000), { kind: "none" });
  assert.deepEqual(parseRangeHeader(null, 0), { kind: "none" });
  assert.deepEqual(parseRangeHeader(undefined, 0), { kind: "none" });
});

test("parseRangeHeader: bytes=0- selects the whole artifact", () => {
  assert.deepEqual(parseRangeHeader("bytes=0-", 1000), { kind: "range", start: 0, end: 999 });
  assert.deepEqual(parseRangeHeader("bytes=0-", 1), { kind: "range", start: 0, end: 0 });
  assert.deepEqual(parseRangeHeader("bytes=0-", 18_002_065), {
    kind: "range",
    start: 0,
    end: 18_002_064,
  });
});

test("parseRangeHeader: bytes=100-199 selects an inclusive slice", () => {
  assert.deepEqual(parseRangeHeader("bytes=100-199", 1000), { kind: "range", start: 100, end: 199 });
  assert.deepEqual(parseRangeHeader("bytes=5-5", 1000), { kind: "range", start: 5, end: 5 });
  assert.deepEqual(parseRangeHeader(" bytes=0007-0009 ", 1000), { kind: "range", start: 7, end: 9 });
  assert.deepEqual(parseRangeHeader("BYTES=0-1", 2), { kind: "range", start: 0, end: 1 });
  assert.deepEqual(parseRangeHeader("bytes=999-999", 1000), { kind: "range", start: 999, end: 999 });
});

test("parseRangeHeader: bytes=100- extends to size-1", () => {
  assert.deepEqual(parseRangeHeader("bytes=100-", 1000), { kind: "range", start: 100, end: 999 });
  assert.deepEqual(parseRangeHeader("bytes=999-", 1000), { kind: "range", start: 999, end: 999 });
  assert.deepEqual(parseRangeHeader("bytes=0-", 2048), { kind: "range", start: 0, end: 2047 });
});

test("parseRangeHeader: clamps end to size-1", () => {
  assert.deepEqual(parseRangeHeader("bytes=100-1999", 1000), { kind: "range", start: 100, end: 999 });
  assert.deepEqual(parseRangeHeader("bytes=0-999999999999999999999", 1000), {
    kind: "range",
    start: 0,
    end: 999,
  });
});

test("parseRangeHeader: suffix bytes=-N returns the last N bytes", () => {
  assert.deepEqual(parseRangeHeader("bytes=-100", 1000), { kind: "range", start: 900, end: 999 });
  assert.deepEqual(parseRangeHeader("bytes=-999", 1000), { kind: "range", start: 1, end: 999 });
  assert.deepEqual(parseRangeHeader("bytes=-1000", 1000), { kind: "range", start: 0, end: 999 });
  assert.deepEqual(parseRangeHeader("bytes=-5000", 1000), { kind: "range", start: 0, end: 999 });
});

test("parseRangeHeader: rejects zero or empty suffix ranges", () => {
  assert.deepEqual(parseRangeHeader("bytes=-0", 1000), { kind: "invalid" });
  assert.deepEqual(parseRangeHeader("bytes=-00", 1000), { kind: "invalid" });
  assert.deepEqual(parseRangeHeader("bytes=-", 1000), { kind: "invalid" });
  assert.deepEqual(parseRangeHeader("bytes=--5", 1000), { kind: "invalid" });
});

test("parseRangeHeader: rejects malformed and unsupported ranges", () => {
  const invalid = [
    "",
    "   ",
    "bytes=",
    "bytes=abc",
    "bytes=1",
    "bytes=1-2-3",
    "bytes=+1-2",
    "bytes=1.5-2",
    "bytes= 1-2",
    "bytes=1- 2",
    "bytes =0-1",
    "bytes=0-1;x",
    "items=0-1",
    "bytes=0_1",
    "bytes=0-\n",
  ];
  for (const header of invalid) {
    assert.deepEqual(
      parseRangeHeader(header, 1000),
      { kind: "invalid" },
      `must reject ${JSON.stringify(header)}`
    );
  }
});

test("parseRangeHeader: rejects multiple ranges", () => {
  const invalid = [
    "bytes=0-1,2-3",
    "bytes=0-1, 2-3",
    "bytes=0-,100-199",
    "bytes=0-1,",
    ",bytes=0-1",
    "bytes=0-1,bytes=2-3",
  ];
  for (const header of invalid) {
    assert.deepEqual(
      parseRangeHeader(header, 1000),
      { kind: "invalid" },
      `must reject ${JSON.stringify(header)}`
    );
  }
});

test("parseRangeHeader: rejects unsatisfiable and reversed ranges", () => {
  for (const header of ["bytes=1000-", "bytes=1000-1000", "bytes=1000-2000", "bytes=5000-6000"]) {
    assert.deepEqual(
      parseRangeHeader(header, 1000),
      { kind: "invalid" },
      `must reject ${header} at size 1000`
    );
  }
  assert.deepEqual(parseRangeHeader("bytes=200-100", 1000), { kind: "invalid" });
  assert.deepEqual(parseRangeHeader("bytes=5-4", 10), { kind: "invalid" });
});

test("parseRangeHeader: rejects any byte range for zero or invalid artifact size", () => {
  for (const header of ["bytes=0-", "bytes=0-0", "bytes=-1"]) {
    assert.deepEqual(
      parseRangeHeader(header, 0),
      { kind: "invalid" },
      `must reject ${header} at size 0`
    );
  }
  for (const size of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1]) {
    assert.deepEqual(parseRangeHeader("bytes=0-1", size), { kind: "invalid" });
  }
});

test("parseRangeHeader: rejects oversized headers and non-string input", () => {
  const oversized = `bytes=0-${"0".repeat(MAX_RANGE_HEADER_LENGTH)}`;
  assert.ok(oversized.length > MAX_RANGE_HEADER_LENGTH);
  assert.deepEqual(parseRangeHeader(oversized, 1000), { kind: "invalid" });

  const padded = `${" ".repeat(MAX_RANGE_HEADER_LENGTH)}bytes=0-1`;
  assert.deepEqual(parseRangeHeader(padded, 1000), { kind: "invalid" });
  assert.deepEqual(parseRangeHeader("bytes=0-1", 1000), { kind: "range", start: 0, end: 1 });

  assert.deepEqual(parseRangeHeader(123, 1000), { kind: "invalid" });
  assert.deepEqual(parseRangeHeader([], 1000), { kind: "invalid" });
});

test("sliceByteRange: returns an inclusive Uint8Array slice", () => {
  const buffer = bytes(10, 20, 30, 40, 50);
  assert.deepEqual(Array.from(sliceByteRange(buffer, 1, 3)), [20, 30, 40]);
  assert.deepEqual(Array.from(sliceByteRange(buffer, 0, 4)), [10, 20, 30, 40, 50]);
  assert.deepEqual(Array.from(sliceByteRange(buffer, 4, 4)), [50]);

  const empty = new ArrayBuffer(0);
  assert.throws(() => sliceByteRange(empty, 0, 0), RangeError);
});

test("sliceByteRange: rejects invalid bounds", () => {
  const buffer = bytes(1, 2, 3, 4);
  const invalid = [
    [-1, 1],
    [2, 1],
    [0, 4],
    [0, 3.5],
    [0.5, 2],
    [Number.NaN, 1],
    [0, Number.POSITIVE_INFINITY],
  ];
  for (const [start, end] of invalid) {
    assert.throws(() => sliceByteRange(buffer, start, end), RangeError);
  }
});

test("parseRangeHeader + sliceByteRange: slices bytes=100-199 from a 1000-byte artifact", () => {
  const full = new Uint8Array(1000);
  for (let i = 0; i < full.length; i++) {
    full[i] = i & 0xff;
  }
  const parsed = parseRangeHeader("bytes=100-199", full.byteLength);
  assert.equal(parsed.kind, "range");
  const slice = sliceByteRange(full.buffer, parsed.start, parsed.end);
  assert.equal(slice.byteLength, 100);
  assert.equal(slice[0], 100);
  assert.equal(slice[99], 199);
  assert.deepEqual(Array.from(slice), Array.from(full.subarray(100, 200)));
});

test("buildManifestHeaders: manifest response headers stay unchanged", () => {
  const headers = buildManifestHeaders();
  assert.equal(headers.get("content-type"), "application/json; charset=utf-8");
  assert.equal(headers.get("cache-control"), "no-store");
  assert.equal(headers.get("accept-ranges"), null);
  assert.equal(headers.get("content-range"), null);
  assert.equal(headers.get("content-length"), null);
  assert.equal(headers.get("content-disposition"), null);
});

test("buildApkHeaders: full APK response advertises Accept-Ranges", () => {
  const headers = buildApkHeaders();
  assert.equal(headers.get("content-type"), "application/vnd.android.package-archive");
  assert.equal(headers.get("cache-control"), "public, max-age=300");
  assert.equal(headers.get("content-disposition"), 'attachment; filename="roadshield.apk"');
  assert.equal(headers.get("accept-ranges"), "bytes");
  assert.equal(headers.get("content-range"), null);
  assert.equal(headers.get("content-length"), null);
});

test("buildApkRangeHeaders: partial response has Content-Range and Content-Length", () => {
  const headers = buildApkRangeHeaders(100, 199, 1000);
  assert.equal(headers.get("content-type"), "application/vnd.android.package-archive");
  assert.equal(headers.get("cache-control"), "public, max-age=300");
  assert.equal(headers.get("content-disposition"), 'attachment; filename="roadshield.apk"');
  assert.equal(headers.get("accept-ranges"), "bytes");
  assert.equal(headers.get("content-range"), "bytes 100-199/1000");
  assert.equal(headers.get("content-length"), "100");

  const single = buildApkRangeHeaders(999, 999, 1000);
  assert.equal(single.get("content-range"), "bytes 999-999/1000");
  assert.equal(single.get("content-length"), "1");
});

test("buildRangeNotSatisfiableHeaders: 416 reports unsatisfiable Content-Range", () => {
  const headers = buildRangeNotSatisfiableHeaders(1000);
  assert.equal(headers.get("content-range"), "bytes */1000");
  assert.equal(headers.get("accept-ranges"), "bytes");
  assert.equal(headers.get("cache-control"), "no-store");
  assert.equal(headers.get("content-type"), "text/plain; charset=utf-8");
  assert.equal(headers.get("content-disposition"), null);
  assert.equal(headers.get("content-length"), null);

  assert.equal(buildRangeNotSatisfiableHeaders(0).get("content-range"), "bytes */0");
});
