/* PNG: CRC32, đóng gói lại, và chuyển icon tối ưu của Apple (CgBI — IDAT
   raw-deflate, thứ tự kênh BGRA, alpha premultiplied) thành PNG chuẩn mà
   trình duyệt hiển thị được. Port từ server/lib/png.js sang Web API;
   không chuyển được thì trả null. */
import { inflateRawBytes, deflateZlibBytes } from './util.js';

const PNG_CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();
function crc32Bytes(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = PNG_CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const out = new Uint8Array(12 + data.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.length);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  view.setUint32(8 + data.length, crc32Bytes(out.subarray(4, 8 + data.length)));
  return out;
}
function isPng(bytes) {
  return bytes.length > 8 &&
    bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
    bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a;
}
function isCgBI(bytes) {
  return isPng(bytes) && bytes.length > 16 &&
    new TextDecoder('ascii').decode(bytes.subarray(12, 16)) === 'CgBI';
}
function concatBytes(parts) {
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let p = 0;
  for (const part of parts) { out.set(part, p); p += part.length; }
  return out;
}

/** Chuyển PNG CgBI thành PNG RGBA chuẩn. Trả Uint8Array hoặc null. */
async function convertCgBI(bytes) {
  try {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let p = 8;
    let width = 0, height = 0, bitDepth = 0, colorType = 0;
    const idatParts = [];
    while (p + 8 <= bytes.length) {
      const len = view.getUint32(p);
      const type = new TextDecoder('ascii').decode(bytes.subarray(p + 4, p + 8));
      const data = bytes.subarray(p + 8, p + 8 + len);
      if (type === 'IHDR') {
        width = view.getUint32(p + 8);
        height = view.getUint32(p + 12);
        bitDepth = data[8];
        colorType = data[9];
      } else if (type === 'IDAT') {
        idatParts.push(data.slice());
      } else if (type === 'IEND') break;
      p += 12 + len;
    }
    if (!width || !height || bitDepth !== 8 || colorType !== 6) return null;
    if (width > 2048 || height > 2048) return null;
    const raw = await inflateRawBytes(
      concatBytes(idatParts), height * (1 + width * 4) + 1024);
    const stride = width * 4;
    if (raw.length < height * (1 + stride)) return null;
    const pixels = new Uint8Array(height * stride);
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
      // CgBI lưu BGRA, alpha premultiplied: đổi R/B và gỡ premultiply.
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
    const ihdr = new Uint8Array(13);
    const ihdrView = new DataView(ihdr.buffer);
    ihdrView.setUint32(0, width);
    ihdrView.setUint32(4, height);
    ihdr[8] = 8; ihdr[9] = 6;
    const scanlines = new Uint8Array(height * (1 + stride));
    for (let y = 0; y < height; y++) {
      scanlines[y * (1 + stride)] = 0;
      scanlines.set(pixels.subarray(y * stride, (y + 1) * stride),
        y * (1 + stride) + 1);
    }
    return concatBytes([
      new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      pngChunk('IHDR', ihdr),
      pngChunk('IDAT', await deflateZlibBytes(scanlines)),
      pngChunk('IEND', new Uint8Array(0)),
    ]);
  } catch {
    return null;
  }
}

/** PNG hiển thị được trên trình duyệt, hoặc null. */
async function normalizeIcon(bytes) {
  if (!isPng(bytes)) return null;
  if (isCgBI(bytes)) return convertCgBI(bytes);
  return bytes;
}

export { isPng, isCgBI, convertCgBI, normalizeIcon, crc32Bytes, concatBytes,
  PNG_CRC_TABLE, pngChunk };
