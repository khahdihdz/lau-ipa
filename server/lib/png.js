'use strict';
/* PNG helpers: CRC32, re-encode, and conversion of Apple-optimised
   (CgBI) icons — raw-deflate IDAT, BGRA channel order, no CRC reliance —
   into a normal PNG browsers can display. Best-effort: returns null
   when conversion is not possible. */
const zlib = require('zlib');

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, 'ascii');
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}
function isPng(buf) {
  return buf.length > 8 && buf.toString('hex', 0, 8) === '89504e470d0a1a0a';
}
function isCgBI(buf) {
  return isPng(buf) && buf.length > 16 && buf.toString('ascii', 12, 16) === 'CgBI';
}

/** Convert a CgBI PNG to a standard RGBA PNG. Returns Buffer or null. */
function convertCgBI(buf) {
  try {
    let p = 8;
    let width = 0, height = 0, bitDepth = 0, colorType = 0;
    const idatParts = [];
    while (p + 8 <= buf.length) {
      const len = buf.readUInt32BE(p);
      const type = buf.toString('ascii', p + 4, p + 8);
      const data = buf.subarray(p + 8, p + 8 + len);
      if (type === 'IHDR') {
        width = data.readUInt32BE(0);
        height = data.readUInt32BE(4);
        bitDepth = data[8];
        colorType = data[9];
      } else if (type === 'IDAT') {
        idatParts.push(Buffer.from(data));
      } else if (type === 'IEND') break;
      p += 12 + len;
    }
    // Only handle the common icon case: 8-bit RGBA (colour type 6).
    if (!width || !height || bitDepth !== 8 || colorType !== 6) return null;
    if (width > 2048 || height > 2048) return null;
    const raw = zlib.inflateRawSync(Buffer.concat(idatParts), {
      maxOutputLength: height * (1 + width * 4) + 1024,
    });
    const stride = width * 4;
    if (raw.length < height * (1 + stride)) return null;
    const pixels = Buffer.alloc(height * stride);
    for (let y = 0; y < height; y++) {
      const filter = raw[y * (1 + stride)];
      const rowIn = raw.subarray(y * (1 + stride) + 1, (y + 1) * (1 + stride));
      const rowOut = pixels.subarray(y * stride, (y + 1) * stride);
      const prev = y > 0 ? pixels.subarray((y - 1) * stride, y * stride) : null;
      for (let i = 0; i < stride; i++) {
        const a = i >= 4 ? rowOut[i - 4] : 0;
        const b = prev ? prev[i] : 0;
        const c = prev && i >= 4 ? prev[i - 4] : 0;
        let v = rowIn[i];
        if (filter === 1) v = (v + a) & 0xff;
        else if (filter === 2) v = (v + b) & 0xff;
        else if (filter === 3) v = (v + ((a + b) >> 1)) & 0xff;
        else if (filter === 4) {
          const pa = Math.abs(b - c), pb = Math.abs(a - c), pc = Math.abs(a + b - 2 * c);
          v = (v + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c)) & 0xff;
        } else if (filter !== 0) return null;
        rowOut[i] = v;
      }
      // CgBI stores BGRA; swap R and B. Alpha is premultiplied in CgBI —
      // un-premultiply where possible so colours look right in browsers.
      for (let x = 0; x < width; x++) {
        const o = x * 4;
        const bch = rowOut[o], g = rowOut[o + 1], r = rowOut[o + 2], a = rowOut[o + 3];
        if (a > 0 && a < 255) {
          rowOut[o] = Math.min(255, Math.round((r * 255) / a));
          rowOut[o + 1] = Math.min(255, Math.round((g * 255) / a));
          rowOut[o + 2] = Math.min(255, Math.round((bch * 255) / a));
        } else {
          rowOut[o] = r; rowOut[o + 2] = bch;
        }
      }
    }
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(width, 0);
    ihdr.writeUInt32BE(height, 4);
    ihdr[8] = 8; ihdr[9] = 6; // 8-bit RGBA, compression/filter/interlace = 0
    const scanlines = Buffer.alloc(height * (1 + stride));
    for (let y = 0; y < height; y++) {
      scanlines[y * (1 + stride)] = 0;
      pixels.copy(scanlines, y * (1 + stride) + 1, y * stride, (y + 1) * stride);
    }
    return Buffer.concat([
      Buffer.from('89504e470d0a1a0a', 'hex'),
      chunk('IHDR', ihdr),
      chunk('IDAT', zlib.deflateSync(scanlines)),
      chunk('IEND', Buffer.alloc(0)),
    ]);
  } catch {
    return null;
  }
}

/** Return a browser-displayable PNG buffer, or null. */
function normalizeIcon(buf) {
  if (!isPng(buf)) return null;
  if (isCgBI(buf)) return convertCgBI(buf);
  return buf;
}

module.exports = { isPng, isCgBI, convertCgBI, normalizeIcon, crc32 };
