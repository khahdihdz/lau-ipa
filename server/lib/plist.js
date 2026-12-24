'use strict';
/* Minimal Apple plist parser: XML plist + binary plist (bplist00).
   Zero dependencies. Returns plain JS values (Date for <date>, Buffer for <data>). */

function decodeXmlEntities(s) {
  return s
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function parseXmlPlist(text) {
  // Tokenize tags; plist XML is a small, well-defined subset.
  const tokens = [];
  const re = /<(\/?)([A-Za-z][\w.-]*)((?:\s+[\w.-]+="[^"]*")*)\s*(\/?)>|([^<]+)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[5] !== undefined) {
      if (m[5].trim() !== '') tokens.push({ t: 'text', v: decodeXmlEntities(m[5]) });
    } else if (m[2] === '?xml' || m[2] === '!DOCTYPE') {
      continue;
    } else {
      tokens.push({ t: m[1] ? 'close' : (m[4] ? 'empty' : 'open'), v: m[2] });
    }
  }
  let pos = 0;
  function parseValue() {
    const tok = tokens[pos];
    if (!tok) throw new Error('plist XML kết thúc bất ngờ');
    if (tok.t === 'empty') {
      pos++;
      if (tok.v === 'true') return true;
      if (tok.v === 'false') return false;
      if (tok.v === 'string') return '';
      if (tok.v === 'dict') return {};
      if (tok.v === 'array') return [];
      if (tok.v === 'data') return Buffer.alloc(0);
      return null;
    }
    if (tok.t !== 'open') throw new Error('plist XML không hợp lệ tại thẻ ' + tok.v);
    const tag = tok.v;
    pos++;
    if (tag === 'plist') {
      const v = parseValue();
      return v;
    }
    if (tag === 'dict') {
      const obj = {};
      while (tokens[pos] && tokens[pos].t !== 'close') {
        const keyTok = tokens[pos];
        if (!keyTok || keyTok.v !== 'key') throw new Error('plist dict thiếu <key>');
        pos++; // <key>
        const keyText = tokens[pos] && tokens[pos].t === 'text' ? tokens[pos++].v : '';
        if (tokens[pos] && tokens[pos].t === 'close') pos++; // </key>
        obj[keyText] = parseValue();
      }
      pos++; // </dict>
      return obj;
    }
    if (tag === 'array') {
      const arr = [];
      while (tokens[pos] && tokens[pos].t !== 'close') arr.push(parseValue());
      pos++; // </array>
      return arr;
    }
    // Scalar tags: string, integer, real, date, data, key, true, false
    let textVal = '';
    if (tokens[pos] && tokens[pos].t === 'text') textVal = tokens[pos++].v;
    if (tokens[pos] && tokens[pos].t === 'close') pos++;
    switch (tag) {
      case 'string': case 'key': return textVal;
      case 'integer': return parseInt(textVal, 10);
      case 'real': return parseFloat(textVal);
      case 'date': return new Date(textVal);
      case 'data': return Buffer.from(textVal.replace(/\s+/g, ''), 'base64');
      case 'true': return true;
      case 'false': return false;
      default: return textVal;
    }
  }
  return parseValue();
}

function parseBinaryPlist(buf) {
  if (buf.length < 40 || buf.toString('ascii', 0, 8) !== 'bplist00') {
    throw new Error('Không phải binary plist (bplist00)');
  }
  const trailer = buf.subarray(buf.length - 32);
  const offsetIntSize = trailer[6];
  const refSize = trailer[7];
  const numObjects = Number(trailer.readBigUInt64BE(8));
  const topObject = Number(trailer.readBigUInt64BE(16));
  const offsetTableOffset = Number(trailer.readBigUInt64BE(24));
  if (numObjects > 1000000) throw new Error('Binary plist có quá nhiều object');
  const offsets = [];
  for (let i = 0; i < numObjects; i++) {
    const p = offsetTableOffset + i * offsetIntSize;
    let v = 0;
    for (let j = 0; j < offsetIntSize; j++) v = v * 256 + buf[p + j];
    offsets.push(v);
  }
  function readIntAt(p, size) {
    let v = 0n;
    for (let j = 0; j < size; j++) v = (v << 8n) | BigInt(buf[p + j]);
    return v;
  }
  const seen = new Set();
  function parseObject(index) {
    if (index >= numObjects) throw new Error('Binary plist ref ngoài phạm vi');
    if (seen.has(index)) throw new Error('Binary plist có vòng lặp ref');
    seen.add(index);
    try {
      let p = offsets[index];
      const marker = buf[p++];
      const type = marker >> 4;
      let info = marker & 0x0f;
      let length = info;
      if (info === 0x0f) {
        // Length follows as an int object.
        const lenMarker = buf[p++];
        if ((lenMarker >> 4) !== 0x1) throw new Error('Binary plist length không hợp lệ');
        const lenSize = 1 << (lenMarker & 0x0f);
        length = Number(readIntAt(p, lenSize));
        p += lenSize;
      }
      switch (type) {
        case 0x0: // simple
          if (info === 0x0) return null;
          if (info === 0x8) return false;
          if (info === 0x9) return true;
          return null;
        case 0x1: { // int
          const size = 1 << info;
          const v = readIntAt(p, size);
          return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
        }
        case 0x2: { // real
          const size = 1 << info;
          if (size === 4) return buf.readFloatBE(p);
          if (size === 8) return buf.readDoubleBE(p);
          throw new Error('Binary plist real size không hỗ trợ: ' + size);
        }
        case 0x3: { // date: seconds since 2001-01-01
          const secs = buf.readDoubleBE(p);
          return new Date(Date.UTC(2001, 0, 1) + secs * 1000);
        }
        case 0x4: // data
          return Buffer.from(buf.subarray(p, p + length));
        case 0x5: // ASCII string
          return buf.toString('ascii', p, p + length);
        case 0x6: { // UTF-16BE string
          let s = '';
          for (let i = 0; i < length; i++) s += String.fromCharCode(buf.readUInt16BE(p + i * 2));
          return s;
        }
        case 0x8: // UID
          return Number(readIntAt(p, info + 1));
        case 0xa: { // array
          const arr = [];
          for (let i = 0; i < length; i++) {
            arr.push(parseObject(Number(readIntAt(p + i * refSize, refSize))));
          }
          return arr;
        }
        case 0xd: { // dict
          const obj = {};
          for (let i = 0; i < length; i++) {
            const k = parseObject(Number(readIntAt(p + i * refSize, refSize)));
            const v = parseObject(Number(readIntAt(p + (length + i) * refSize, refSize)));
            obj[String(k)] = v;
          }
          return obj;
        }
        default:
          throw new Error('Binary plist type không hỗ trợ: 0x' + type.toString(16));
      }
    } finally {
      seen.delete(index);
    }
  }
  return parseObject(topObject);
}

/** Parse a plist from a Buffer (XML or binary). */
function parsePlist(buf) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  if (buf.length >= 8 && buf.toString('ascii', 0, 8) === 'bplist00') {
    return parseBinaryPlist(buf);
  }
  const text = buf.toString('utf8');
  const start = text.indexOf('<plist');
  if (start === -1) throw new Error('Không tìm thấy <plist> trong dữ liệu');
  return parseXmlPlist(text.slice(start));
}

/**
 * Extract and parse the XML plist embedded inside a CMS/PKCS#7 signed blob
 * (embedded.mobileprovision, UDID profile-service response).
 */
function parseEmbeddedPlist(buf) {
  const text = buf.toString('latin1');
  const start = text.indexOf('<?xml');
  const plistStart = text.indexOf('<plist');
  const end = text.lastIndexOf('</plist>');
  if (plistStart === -1 || end === -1) {
    throw new Error('Không tìm thấy plist bên trong dữ liệu đã ký (CMS)');
  }
  const xml = text.slice(start !== -1 && start < plistStart ? start : plistStart, end + 8);
  return parseXmlPlist(xml.slice(xml.indexOf('<plist')));
}

function escapeXml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}

module.exports = { parsePlist, parseXmlPlist, parseBinaryPlist, parseEmbeddedPlist, escapeXml };
