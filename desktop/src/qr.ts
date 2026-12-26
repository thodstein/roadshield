/**
 * Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC level M, versions 1..10).
 * Produces crisp SVG markup for LAN sync pairing URIs and server share URIs.
 */

interface VersionSpec {
  version: number;
  dataCodewords: number;
  ecPerBlock: number;
  blocksGroup1: number;
  dataGroup1: number;
  blocksGroup2: number;
  dataGroup2: number;
  alignment: number[];
}

// ISO/IEC 18004 Table 9 (ECC Level M) for versions 1..10.
const SPECS: VersionSpec[] = [
  { version: 1, dataCodewords: 16, ecPerBlock: 10, blocksGroup1: 1, dataGroup1: 16, blocksGroup2: 0, dataGroup2: 0, alignment: [] },
  { version: 2, dataCodewords: 28, ecPerBlock: 16, blocksGroup1: 1, dataGroup1: 28, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 18] },
  { version: 3, dataCodewords: 44, ecPerBlock: 26, blocksGroup1: 1, dataGroup1: 44, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 22] },
  { version: 4, dataCodewords: 64, ecPerBlock: 18, blocksGroup1: 2, dataGroup1: 32, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 26] },
  { version: 5, dataCodewords: 86, ecPerBlock: 24, blocksGroup1: 2, dataGroup1: 43, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 30] },
  { version: 6, dataCodewords: 108, ecPerBlock: 16, blocksGroup1: 4, dataGroup1: 27, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 34] },
  { version: 7, dataCodewords: 124, ecPerBlock: 18, blocksGroup1: 4, dataGroup1: 31, blocksGroup2: 0, dataGroup2: 0, alignment: [6, 22, 38] },
  { version: 8, dataCodewords: 154, ecPerBlock: 22, blocksGroup1: 2, dataGroup1: 38, blocksGroup2: 2, dataGroup2: 39, alignment: [6, 24, 42] },
  { version: 9, dataCodewords: 182, ecPerBlock: 22, blocksGroup1: 3, dataGroup1: 36, blocksGroup2: 2, dataGroup2: 37, alignment: [6, 26, 46] },
  { version: 10, dataCodewords: 216, ecPerBlock: 26, blocksGroup1: 4, dataGroup1: 43, blocksGroup2: 1, dataGroup2: 44, alignment: [6, 28, 50] },
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGenerator(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function pushBits(bits: number[], value: number, count: number) {
  for (let i = count - 1; i >= 0; i--) {
    bits.push((value >>> i) & 1);
  }
}

function encodeCodewords(bytes: Uint8Array, spec: VersionSpec): Uint8Array {
  const ccBits = spec.version <= 9 ? 8 : 16;
  const bits: number[] = [];
  pushBits(bits, 0b0100, 4); // byte mode
  pushBits(bits, bytes.length, ccBits);
  for (const b of bytes) pushBits(bits, b, 8);
  const totalBits = spec.dataCodewords * 8;
  const terminator = Math.min(4, totalBits - bits.length);
  pushBits(bits, 0, terminator);
  while (bits.length % 8 !== 0) bits.push(0);
  const data = new Uint8Array(spec.dataCodewords);
  for (let i = 0; i < bits.length / 8; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
    data[i] = v;
  }
  let pos = bits.length / 8;
  const pads = [0xec, 0x11];
  let pi = 0;
  while (pos < spec.dataCodewords) {
    data[pos++] = pads[pi++ & 1];
  }

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < spec.blocksGroup1; i++) {
    const blk = data.slice(offset, offset + spec.dataGroup1);
    offset += spec.dataGroup1;
    dataBlocks.push(blk);
    ecBlocks.push(rsRemainder(blk, spec.ecPerBlock));
  }
  for (let i = 0; i < spec.blocksGroup2; i++) {
    const blk = data.slice(offset, offset + spec.dataGroup2);
    offset += spec.dataGroup2;
    dataBlocks.push(blk);
    ecBlocks.push(rsRemainder(blk, spec.ecPerBlock));
  }

  const out: number[] = [];
  const maxDataLen = Math.max(spec.dataGroup1, spec.dataGroup2);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) out.push(blk[i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const blk of ecBlocks) out.push(blk[i]);
  }
  return new Uint8Array(out);
}

function bchFormat(bits5: number): number {
  let d = bits5 << 10;
  const g = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((d >>> i) & 1) d ^= g << (i - 10);
  }
  return ((bits5 << 10) | d) ^ 0x5412;
}

function bchVersion(version: number): number {
  let d = version << 12;
  const g = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((d >>> i) & 1) d ^= g << (i - 12);
  }
  return (version << 12) | d;
}

export function encodeQrMatrix(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  const spec = SPECS.find((s) => {
    const headerBytes = s.version <= 9 ? 2 : 3;
    return bytes.length + headerBytes <= s.dataCodewords;
  });
  if (!spec) {
    throw new Error("Текст слишком длинный для QR (максимум ~213 байт)");
  }

  const size = 17 + spec.version * 4;
  const modules: (boolean | null)[][] = Array.from({ length: size }, () => Array<boolean | null>(size).fill(null));
  const reserved: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  const setFixed = (r: number, c: number, val: boolean) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    modules[r][c] = val;
    reserved[r][c] = true;
  };

  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inBorder = dr === -1 || dr === 7 || dc === -1 || dc === 7;
        const inOuter = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFixed(r, c, !inBorder && (inOuter || inCore));
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i++) {
    setFixed(6, i, i % 2 === 0);
    setFixed(i, 6, i % 2 === 0);
  }

  if (spec.alignment.length > 0) {
    for (const r0 of spec.alignment) {
      for (const c0 of spec.alignment) {
        if (reserved[r0][c0]) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setFixed(r0 + dr, c0 + dc, dark);
          }
        }
      }
    }
  }

  // Reserve format info cells and dark module.
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      reserved[8][i] = true;
      reserved[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i++) {
    reserved[8][size - 1 - i] = true;
    reserved[size - 1 - i][8] = true;
  }
  setFixed(size - 8, 8, true);

  if (spec.version >= 7) {
    const vb = bchVersion(spec.version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vb >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = (i % 3) + size - 11;
      setFixed(a, b, bit);
      setFixed(b, a, bit);
    }
  }

  const codewords = encodeCodewords(bytes, spec);
  const allBits: number[] = [];
  for (const cw of codewords) pushBits(allBits, cw, 8);

  let bitIdx = 0;
  let upward = true;
  for (let col = size - 1; col >= 1; col -= 2) {
    if (col === 6) col--;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (!reserved[r][c]) {
          const rawBit = bitIdx < allBits.length ? allBits[bitIdx++] : 0;
          const masked = (r + c) % 2 === 0 ? rawBit ^ 1 : rawBit; // Mask 0
          modules[r][c] = masked === 1;
        }
      }
    }
    upward = !upward;
  }

  // Write format info (ECC M = 00, Mask 0 = 000 => 0b00000).
  const fmt = bchFormat(0b00_000);
  const fmtBit = (i: number) => ((fmt >>> i) & 1) === 1;
  for (let i = 0; i < 6; i++) modules[8][i] = fmtBit(14 - i);
  modules[8][7] = fmtBit(8);
  modules[8][8] = fmtBit(7);
  modules[7][8] = fmtBit(6);
  for (let i = 0; i < 6; i++) modules[5 - i][8] = fmtBit(5 - i);
  for (let i = 0; i < 8; i++) modules[8][size - 1 - i] = fmtBit(i);
  for (let i = 0; i < 7; i++) modules[size - 7 + i][8] = fmtBit(14 - i);

  return modules.map((row) => row.map((v) => v === true));
}

export function renderQrSvg(text: string, cellSize = 4, margin = 2): string {
  const matrix = encodeQrMatrix(text);
  const n = matrix.length;
  const total = (n + margin * 2) * cellSize;
  const rects: string[] = [];
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (matrix[r][c]) {
        rects.push(`<rect x="${(c + margin) * cellSize}" y="${(r + margin) * cellSize}" width="${cellSize}" height="${cellSize}"/>`);
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#ffffff"/><g fill="#060b14">${rects.join("")}</g></svg>`;
}
