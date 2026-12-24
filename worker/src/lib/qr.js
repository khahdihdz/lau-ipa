/* Port từ server/lib/qr.js v1.0.1 (đã sửa lỗi EC codewords ngược thứ tự) sang ESM/Web API. */
/* Self-contained QR Code encoder (byte mode, error-correction level M,
   versions 1-10) rendering to SVG. No external CDN / dependency.
   Mask pattern is fixed (mask 0); format bits are computed correctly for
   that mask, which scanners accept — penalty-based mask selection is an
   optimisation, not a correctness requirement. */

// [totalCodewords, ecPerBlock, [[blockCount, dataCodewordsPerBlock], ...]]
const EC_TABLE_M = {
  1: [26, 10, [[1, 16]]],
  2: [44, 16, [[1, 28]]],
  3: [70, 26, [[1, 44]]],
  4: [100, 18, [[2, 32]]],
  5: [134, 24, [[2, 43]]],
  6: [172, 16, [[4, 27]]],
  7: [196, 18, [[4, 31]]],
  8: [242, 22, [[2, 38], [2, 39]]],
  9: [292, 22, [[3, 36], [2, 37]]],
  10: [346, 26, [[4, 43], [1, 44]]],
};
const ALIGNMENT = {
  1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
  6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
};
const REMAINDER_BITS = { 1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0 };

// GF(256) tables, primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d)
const GF_EXP = new Array(512);
const GF_LOG = new Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}
function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}
function rsGenerator(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= gfMul(poly[j], GF_EXP[i]);
      next[j + 1] ^= poly[j];
    }
    poly = next;
  }
  return poly; // coefficients ascending: poly[0] = constant term, poly[degree] = 1
}
function rsRemainder(data, degree) {
  const gen = rsGenerator(degree); // length degree+1, ascending, gen[degree] = 1
  const result = new Array(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ result.shift();
    result.push(0);
    // Synthetic division needs the generator coefficients from the highest
    // degree down (x^(degree-1) .. x^0), i.e. gen[degree-1] .. gen[0].
    // Using gen[i] here (ascending) produced the EC codewords in reversed
    // order: non-zero Reed-Solomon syndrome, scanners may reject the QR.
    // Regression test: "QR giải mã độc lập" in test/run-tests.js.
    for (let i = 0; i < degree; i++) {
      result[i] ^= gfMul(gen[degree - 1 - i], factor);
    }
  }
  return result;
}

function dataCapacity(version) {
  return EC_TABLE_M[version][2].reduce((sum, [count, per]) => sum + count * per, 0);
}

function encodeDataCodewords(bytes, version) {
  const capacity = dataCapacity(version);
  const bits = [];
  const push = (value, length) => {
    for (let i = length - 1; i >= 0; i--) bits.push((value >> i) & 1);
  };
  push(0b0100, 4); // byte mode
  push(bytes.length, version >= 10 ? 16 : 8);
  for (const b of bytes) push(b, 8);
  const capacityBits = capacity * 8;
  if (bits.length > capacityBits) throw new Error('Dữ liệu quá dài cho mã QR');
  // Terminator + byte alignment + pad bytes
  const terminator = Math.min(4, capacityBits - bits.length);
  for (let i = 0; i < terminator; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const pads = [0xec, 0x11];
  let padIndex = 0;
  while (bits.length < capacityBits) {
    push(pads[padIndex++ % 2], 8);
  }
  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
    codewords.push(v);
  }
  return codewords;
}

function interleaveWithEc(dataCodewords, version) {
  const [, ecPerBlock, groups] = EC_TABLE_M[version];
  const blocks = [];
  let offset = 0;
  for (const [count, per] of groups) {
    for (let i = 0; i < count; i++) {
      const data = dataCodewords.slice(offset, offset + per);
      offset += per;
      blocks.push({ data, ec: rsRemainder(data, ecPerBlock) });
    }
  }
  const result = [];
  const maxData = Math.max(...blocks.map((b) => b.data.length));
  for (let i = 0; i < maxData; i++) {
    for (const b of blocks) if (i < b.data.length) result.push(b.data[i]);
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const b of blocks) result.push(b.ec[i]);
  }
  return result;
}

function formatBits(mask) {
  // EC level M indicator = 00; data = (00 << 3) | mask
  const data = mask;
  let d = data << 10;
  const gen = 0x537;
  for (let i = 14; i >= 10; i--) {
    if ((d >> i) & 1) d ^= gen << (i - 10);
  }
  return ((data << 10) | d) ^ 0x5412;
}
function versionBits(version) {
  let d = version << 12;
  const gen = 0x1f25;
  for (let i = 17; i >= 12; i--) {
    if ((d >> i) & 1) d ^= gen << (i - 12);
  }
  return (version << 12) | d;
}

/** Encode text to a QR module matrix: array of rows of 0/1 (no quiet zone). */
function encodeMatrix(text) {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= 10; v++) {
    const headerBits = 4 + (v >= 10 ? 16 : 8);
    if (headerBits + bytes.length * 8 <= dataCapacity(v) * 8) { version = v; break; }
  }
  if (!version) throw new Error('Link quá dài để tạo mã QR (tối đa ~213 byte ở mức M)');
  const size = version * 4 + 17;
  const modules = Array.from({ length: size }, () => new Array(size).fill(null));
  const set = (x, y, v) => { if (x >= 0 && x < size && y >= 0 && y < size) modules[y][x] = v; };

  function finder(cx, cy) {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        set(cx + dx, cy + dy, dist === 3 || dist <= 1 ? 1 : 0);
      }
    }
  }
  finder(3, 3);
  finder(size - 4, 3);
  finder(3, size - 4);
  // Timing patterns
  for (let i = 0; i < size; i++) {
    if (modules[6][i] === null) modules[6][i] = i % 2 === 0 ? 1 : 0;
    if (modules[i][6] === null) modules[i][6] = i % 2 === 0 ? 1 : 0;
  }
  // Alignment patterns
  const centers = ALIGNMENT[version];
  for (const cy of centers) {
    for (const cx of centers) {
      const nearFinder =
        (cx <= 8 && cy <= 8) || (cx >= size - 9 && cy <= 8) || (cx <= 8 && cy >= size - 9);
      if (nearFinder) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1 ? 1 : 0);
        }
      }
    }
  }
  // Reserve format info areas (+ dark module)
  for (let i = 0; i < 9; i++) {
    if (modules[8][i] === null) modules[8][i] = 0;
    if (modules[i][8] === null) modules[i][8] = 0;
  }
  for (let i = 0; i < 8; i++) {
    if (modules[8][size - 1 - i] === null) modules[8][size - 1 - i] = 0;
    if (modules[size - 1 - i][8] === null) modules[size - 1 - i][8] = 0;
  }
  modules[size - 8][8] = 1; // dark module
  // Version info areas
  if (version >= 7) {
    for (let i = 0; i < 6; i++) {
      for (let j = 0; j < 3; j++) {
        modules[i][size - 11 + j] = 0;
        modules[size - 11 + j][i] = 0;
      }
    }
  }

  // Data placement (zigzag from bottom-right, mask 0: flip if (x+y) even)
  const codewords = interleaveWithEc(encodeDataCodewords(bytes, version), version);
  const bits = [];
  for (const cw of codewords) for (let i = 7; i >= 0; i--) bits.push((cw >> i) & 1);
  for (let i = 0; i < REMAINDER_BITS[version]; i++) bits.push(0);
  let bitIndex = 0;
  let upward = true;
  for (let x = size - 1; x > 0; x -= 2) {
    if (x === 6) x = 5; // skip timing column
    for (let step = 0; step < size; step++) {
      const y = upward ? size - 1 - step : step;
      for (const xx of [x, x - 1]) {
        if (modules[y][xx] === null) {
          let bit = bitIndex < bits.length ? bits[bitIndex++] : 0;
          if ((xx + y) % 2 === 0) bit ^= 1; // mask 0
          modules[y][xx] = bit;
        }
      }
    }
    upward = !upward;
  }

  // Format information (mask 0)
  const fmt = formatBits(0);
  const fmtBit = (i) => (fmt >> i) & 1;
  // Placement per ISO/IEC 18004 (x = column, y = row; modules[y][x]).
  for (let i = 0; i <= 5; i++) modules[i][8] = fmtBit(i);
  modules[7][8] = fmtBit(6);
  modules[8][8] = fmtBit(7);
  modules[8][7] = fmtBit(8);
  for (let i = 9; i < 15; i++) modules[8][14 - i] = fmtBit(i);
  for (let i = 0; i < 8; i++) modules[8][size - 1 - i] = fmtBit(i);
  for (let i = 8; i < 15; i++) modules[size - 15 + i][8] = fmtBit(i);
  modules[size - 8][8] = 1;

  // Version information
  if (version >= 7) {
    const vb = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = (vb >> i) & 1;
      modules[Math.floor(i / 3)][size - 11 + (i % 3)] = bit;
      modules[size - 11 + (i % 3)][Math.floor(i / 3)] = bit;
    }
  }
  return modules;
}

/** Render text as a QR SVG string (with quiet zone). */
function qrSvg(text, moduleSize = 8) {
  const modules = encodeMatrix(text);
  const quiet = 4;
  const dim = (modules.length + quiet * 2) * moduleSize;
  let path = '';
  for (let y = 0; y < modules.length; y++) {
    for (let x = 0; x < modules.length; x++) {
      if (modules[y][x]) {
        path += 'M' + (x + quiet) * moduleSize + ' ' + (y + quiet) * moduleSize +
          'h' + moduleSize + 'v' + moduleSize + 'h-' + moduleSize + 'z';
      }
    }
  }
  return '<svg xmlns="http://www.w3.org/2000/svg" width="' + dim + '" height="' + dim +
    '" viewBox="0 0 ' + dim + ' ' + dim + '" role="img" aria-label="Mã QR">' +
    '<rect width="100%" height="100%" fill="#ffffff"/>' +
    '<path d="' + path + '" fill="#000000"/></svg>';
}

export { encodeMatrix, qrSvg, EC_TABLE_M, ALIGNMENT, REMAINDER_BITS, GF_EXP, GF_LOG,
  gfMul, rsGenerator, rsRemainder, dataCapacity, encodeDataCodewords,
  interleaveWithEc, formatBits, versionBits };
