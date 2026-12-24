/* Đọc plist của Apple: XML plist + binary plist (bplist00), trên Uint8Array.
   Port từ server/lib/plist.js (bản Node dùng Buffer) sang Web API chuẩn để
   chạy được trên Cloudflare Workers, trong trình duyệt và trong test Node.
   Giá trị trả về: object/array/string/number/boolean/Date/Uint8Array(<data>). */
import { base64ToBytes } from './util.js';

function decodeXmlEntities(s) {
  return s
    .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function parseXmlPlist(text) {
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
      if (tok.v === 'data') return new Uint8Array(0);
      return null;
    }
    if (tok.t !== 'open') throw new Error('plist XML không hợp lệ tại thẻ ' + tok.v);
    const tag = tok.v;
    pos++;
    if (tag === 'plist') return parseValue();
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
    let textVal = '';
    if (tokens[pos] && tokens[pos].t === 'text') textVal = tokens[pos++].v;
    if (tokens[pos] && tokens[pos].t === 'close') pos++;
    switch (tag) {
      case 'string': case 'key': return textVal;
      case 'integer': return parseInt(textVal, 10);
      case 'real': return parseFloat(textVal);
      case 'date': return new Date(textVal);
      case 'data': return base64ToBytes(textVal);
      case 'true': return true;
      case 'false': return false;
      default: return textVal;
    }
  }
  return parseValue();
}

function parseBinaryPlist(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = new TextDecoder('ascii').decode(bytes.subarray(0, 8));
  if (bytes.length < 40 || magic !== 'bplist00') {
    throw new Error('Không phải binary plist (bplist00)');
  }
  const trailerOff = bytes.length - 32;
  const offsetIntSize = bytes[trailerOff + 6];
  const refSize = bytes[trailerOff + 7];
  const numObjects = Number(view.getBigUint64(trailerOff + 8));
  const topObject = Number(view.getBigUint64(trailerOff + 16));
  const offsetTableOffset = Number(view.getBigUint64(trailerOff + 24));
  if (numObjects > 1000000) throw new Error('Binary plist có quá nhiều object');
  if (offsetTableOffset + numObjects * offsetIntSize > bytes.length) {
    throw new Error('Binary plist hỏng: bảng offset nằm ngoài dữ liệu');
  }
  const offsets = [];
  for (let i = 0; i < numObjects; i++) {
    const p = offsetTableOffset + i * offsetIntSize;
    let v = 0;
    for (let j = 0; j < offsetIntSize; j++) v = v * 256 + bytes[p + j];
    offsets.push(v);
  }
  function readIntAt(p, size) {
    let v = 0n;
    for (let j = 0; j < size; j++) v = (v << 8n) | BigInt(bytes[p + j]);
    return v;
  }
  const seen = new Set();
  function parseObject(index) {
    if (index >= numObjects) throw new Error('Binary plist ref ngoài phạm vi');
    if (seen.has(index)) throw new Error('Binary plist có vòng lặp ref');
    seen.add(index);
    try {
      let p = offsets[index];
      const marker = bytes[p++];
      const type = marker >> 4;
      const info = marker & 0x0f;
      let length = info;
      if (info === 0x0f) {
        const lenMarker = bytes[p++];
        if ((lenMarker >> 4) !== 0x1) throw new Error('Binary plist length không hợp lệ');
        const lenSize = 1 << (lenMarker & 0x0f);
        length = Number(readIntAt(p, lenSize));
        p += lenSize;
      }
      switch (type) {
        case 0x0:
          if (info === 0x8) return false;
          if (info === 0x9) return true;
          return null;
        case 0x1: {
          const v = readIntAt(p, 1 << info);
          return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
        }
        case 0x2: {
          const size = 1 << info;
          if (size === 4) return view.getFloat32(p);
          if (size === 8) return view.getFloat64(p);
          throw new Error('Binary plist real size không hỗ trợ: ' + size);
        }
        case 0x3: {
          const secs = view.getFloat64(p);
          return new Date(Date.UTC(2001, 0, 1) + secs * 1000);
        }
        case 0x4:
          return bytes.slice(p, p + length);
        case 0x5:
          return new TextDecoder('ascii').decode(bytes.subarray(p, p + length));
        case 0x6: {
          let s = '';
          for (let i = 0; i < length; i++) s += String.fromCharCode(view.getUint16(p + i * 2));
          return s;
        }
        case 0x8:
          return Number(readIntAt(p, info + 1));
        case 0xa: {
          const arr = [];
          for (let i = 0; i < length; i++) {
            arr.push(parseObject(Number(readIntAt(p + i * refSize, refSize))));
          }
          return arr;
        }
        case 0xd: {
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

/** Đọc plist từ Uint8Array (XML hoặc binary). */
function parsePlist(bytes) {
  if (!(bytes instanceof Uint8Array)) bytes = new Uint8Array(bytes);
  if (bytes.length >= 8 &&
      new TextDecoder('ascii').decode(bytes.subarray(0, 8)) === 'bplist00') {
    return parseBinaryPlist(bytes);
  }
  const text = new TextDecoder('utf-8').decode(bytes);
  const start = text.indexOf('<plist');
  if (start === -1) throw new Error('Không tìm thấy <plist> trong dữ liệu');
  return parseXmlPlist(text.slice(start));
}

/** Plist XML nằm trong blob đã ký CMS/PKCS#7 (embedded.mobileprovision,
    phản hồi Profile Service chứa UDID). Giải mã latin1 thủ công để chỉ số
    ký tự khớp chỉ số byte. */
function parseEmbeddedPlist(bytes) {
  let text = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    text += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  const plistStart = text.indexOf('<plist');
  const end = text.lastIndexOf('</plist>');
  if (plistStart === -1 || end === -1) {
    throw new Error('Không tìm thấy plist bên trong dữ liệu đã ký (CMS)');
  }
  // XML trong blob CMS là UTF-8; giải mã lại đúng đoạn đó từ byte gốc.
  const xmlBytes = bytes.subarray(plistStart, end + 8);
  return parseXmlPlist(new TextDecoder('utf-8').decode(xmlBytes));
}

export { parsePlist, parseXmlPlist, parseBinaryPlist, parseEmbeddedPlist, decodeXmlEntities };
