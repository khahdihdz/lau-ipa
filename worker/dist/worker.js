/* Lẩu IPA — Cloudflare Workers, bản ghép một file từ worker/src/.
   Sinh bằng: node worker/scripts/build-dist.mjs — đừng sửa tay file này. */
/* ===== src/lib/util.js ===== */
/* Lẩu IPA — tiện ích dùng chung cho Worker, trình duyệt (/core.js) và test Node.
   Không dùng API riêng của Node; chỉ dùng Web API chuẩn (TextEncoder,
   DecompressionStream, CompressionStream, crypto.subtle). */

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function escapeXml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
}
function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return 'không rõ';
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toFixed(v >= 100 ? 0 : 1) + ' ' + units[i];
}
function bytesToBase64(bytes) {
  let bin = '';
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}
function base64ToBytes(b64) {
  const bin = atob(String(b64).replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function randomId(length) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  const bytes = new Uint8Array(length || 12);
  crypto.getRandomValues(bytes);
  let s = '';
  for (const b of bytes) s += alphabet[b % alphabet.length];
  return s;
}
function timingSafeEqualStr(a, b) {
  const ea = new TextEncoder().encode(String(a));
  const eb = new TextEncoder().encode(String(b));
  if (ea.length !== eb.length) return false;
  let diff = 0;
  for (let i = 0; i < ea.length; i++) diff |= ea[i] ^ eb[i];
  return diff === 0;
}

/* Giải nén raw-deflate (zip method 8, IDAT của CgBI) với trần dung lượng ra.
   Vượt trần thì hủy stream và ném lỗi — chống zip bomb ở mức từng mục. */
async function inflateRawBytes(bytes, maxBytes) {
  const stream = new Blob([bytes]).stream()
    .pipeThrough(new DecompressionStream('deflate-raw'));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error('Dữ liệu giải nén vượt giới hạn ' + maxBytes + ' byte');
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  return out;
}
/* Nén zlib (deflate có wrapper) cho IDAT của PNG chuẩn. */
async function deflateZlibBytes(bytes) {
  const stream = new Blob([bytes]).stream()
    .pipeThrough(new CompressionStream('deflate'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/* Manifest OTA đúng cấu trúc Apple. iconUrl có thể null. */
function buildManifestPlist(opts) {
  const assets = [
    '        <dict>\n          <key>kind</key><string>software-package</string>\n' +
    '          <key>url</key><string>' + escapeXml(opts.ipaUrl) + '</string>\n        </dict>',
  ];
  if (opts.iconUrl) {
    for (const kind of ['display-image', 'full-size-image']) {
      assets.push(
        '        <dict>\n          <key>kind</key><string>' + kind + '</string>\n' +
        '          <key>needs-shine</key><false/>\n' +
        '          <key>url</key><string>' + escapeXml(opts.iconUrl) + '</string>\n        </dict>');
    }
  }
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ' +
    '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' +
    '<plist version="1.0">\n<dict>\n  <key>items</key>\n  <array>\n    <dict>\n' +
    '      <key>assets</key>\n      <array>\n' + assets.join('\n') + '\n      </array>\n' +
    '      <key>metadata</key>\n      <dict>\n' +
    '        <key>bundle-identifier</key><string>' + escapeXml(opts.bundleId) + '</string>\n' +
    '        <key>bundle-version</key><string>' + escapeXml(opts.version) + '</string>\n' +
    '        <key>kind</key><string>software</string>\n' +
    '        <key>title</key><string>' + escapeXml(opts.name) + '</string>\n' +
    '      </dict>\n    </dict>\n  </array>\n</dict>\n</plist>\n';
}
function buildItmsLink(manifestUrl) {
  return 'itms-services://?action=download-manifest&url=' + encodeURIComponent(manifestUrl);
}
/* Profile lấy UDID (Profile Service): iPhone POST plist đã ký CMS về callback. */
function buildMobileconfig(callbackUrl, uuid, identifier) {
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ' +
    '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' +
    '<plist version="1.0">\n<dict>\n' +
    '  <key>PayloadContent</key>\n  <dict>\n' +
    '    <key>URL</key><string>' + escapeXml(callbackUrl) + '</string>\n' +
    '    <key>DeviceAttributes</key>\n    <array>\n' +
    '      <string>UDID</string>\n      <string>PRODUCT</string>\n' +
    '      <string>VERSION</string>\n      <string>SERIAL</string>\n    </array>\n  </dict>\n' +
    '  <key>PayloadOrganization</key><string>Lẩu IPA</string>\n' +
    '  <key>PayloadDisplayName</key><string>Lấy UDID — Lẩu IPA</string>\n' +
    '  <key>PayloadVersion</key><integer>1</integer>\n' +
    '  <key>PayloadUUID</key><string>' + escapeXml(uuid) + '</string>\n' +
    '  <key>PayloadIdentifier</key><string>' + escapeXml(identifier) + '</string>\n' +
    '  <key>PayloadDescription</key><string>Profile này chỉ gửi UDID của máy về ' +
    'server để đăng ký cài app Ad Hoc. Không cài đặt gì khác lên máy.</string>\n' +
    '  <key>PayloadType</key><string>Profile Service</string>\n' +
    '</dict>\n</plist>\n';
}

/* Token link cài rút gọn cho mã QR: tham số manifest (ipa/bid/name/version/
   icon) nén deflate + base64url + checksum SHA-256 rút gọn. Link
   itms-services đầy đủ thường vượt sức chứa QR (~213 byte mức M); token này
   đưa QR về một URL ngắn /s/<token> mà Worker giải mã lại được. Checksum chỉ
   để phát hiện token bị sửa/hỏng — tham số sau giải mã vẫn phải qua kiểm tra
   nghiêm ngặt như manifest stateless. */
function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64UrlToBytes(text) {
  const b64 = String(text).replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  return base64ToBytes(padded);
}
async function inflateZlibBytes(bytes, maxBytes) {
  const stream = new Blob([bytes]).stream()
    .pipeThrough(new DecompressionStream('deflate'));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error('Dữ liệu giải nén vượt giới hạn ' + maxBytes + ' byte');
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let p = 0;
  for (const c of chunks) { out.set(c, p); p += c.length; }
  return out;
}
async function installTokenChecksum(payloadBytes) {
  const digest = await crypto.subtle.digest('SHA-256', payloadBytes);
  return bytesToHex(new Uint8Array(digest)).slice(0, 10);
}
async function encodeInstallToken(params) {
  const json = JSON.stringify({
    ipa: params.ipa, bid: params.bid, name: params.name,
    version: params.version, icon: params.icon || '',
  });
  const compressed = await deflateZlibBytes(new TextEncoder().encode(json));
  return 'v1.' + bytesToBase64Url(compressed) + '.' +
    (await installTokenChecksum(compressed));
}
async function decodeInstallToken(token) {
  const value = typeof token === 'string' ? token : '';
  if (value.length > 1024) throw new Error('Token link cài quá dài');
  const parts = value.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1' ||
      !/^[A-Za-z0-9_-]+$/.test(parts[1]) || !/^[0-9a-f]{10}$/.test(parts[2])) {
    throw new Error('Token link cài không hợp lệ');
  }
  let compressed;
  try { compressed = base64UrlToBytes(parts[1]); } catch {
    throw new Error('Token link cài không hợp lệ');
  }
  if ((await installTokenChecksum(compressed)) !== parts[2]) {
    throw new Error('Token link cài đã bị sửa hoặc hỏng');
  }
  let json;
  try {
    json = new TextDecoder('utf-8', { fatal: true })
      .decode(await inflateZlibBytes(compressed, 8192));
  } catch {
    throw new Error('Token link cài không giải mã được');
  }
  let params;
  try { params = JSON.parse(json); } catch {
    throw new Error('Token link cài không hợp lệ');
  }
  if (!params || typeof params !== 'object') {
    throw new Error('Token link cài không hợp lệ');
  }
  return {
    ipa: String(params.ipa || ''), bid: String(params.bid || ''),
    name: String(params.name || ''), version: String(params.version || ''),
    icon: String(params.icon || ''),
  };
}

/* ===== src/lib/plist.js ===== */
/* Đọc plist của Apple: XML plist + binary plist (bplist00), trên Uint8Array.
   Port từ server/lib/plist.js (bản Node dùng Buffer) sang Web API chuẩn để
   chạy được trên Cloudflare Workers, trong trình duyệt và trong test Node.
   Giá trị trả về: object/array/string/number/boolean/Date/Uint8Array(<data>). */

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

/* ===== src/lib/zip.js ===== */
/* Đọc central directory của zip qua hàm đọc theo khoảng (range reader):
   reader(offset, length) -> Promise<Uint8Array> đúng length byte.
   Cùng một code chạy cho: File trong trình duyệt (slice), object R2
   (range get) và test Node (bộ nhớ). Chỉ trích các mục nhỏ (Info.plist,
   mobileprovision, icon) với trần cứng; không giải nén cả archive.
   Chống: path traversal, zip bomb (số mục / tổng giải nén / tỉ lệ), ZIP64. */

const ZIP_MAX_ENTRIES = 50000;
const ZIP_MAX_CENTRAL_DIR = 64 * 1024 * 1024;
const ZIP_MAX_TOTAL_UNCOMPRESSED = 8 * 1024 * 1024 * 1024;
const ZIP_MAX_RATIO = 200;

function zipU16(bytes, p) { return bytes[p] | (bytes[p + 1] << 8); }
function zipU32(bytes, p) {
  return (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) |
    (bytes[p + 3] << 24)) >>> 0;
}
function zipU64(bytes, p) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return Number(view.getBigUint64(p, true));
}
function isUnsafePath(name) {
  if (!name || name.startsWith('/') || name.startsWith('\\')) return true;
  if (/^[A-Za-z]:/.test(name)) return true;
  return name.split(/[\\/]/).some((part) => part === '..');
}

async function zipReadExact(reader, offset, length) {
  const bytes = await reader(offset, length);
  if (!bytes || bytes.length !== length) {
    throw new Error('File bị cắt ngắn (đọc thiếu dữ liệu zip)');
  }
  return bytes;
}

/** Liệt kê mục zip: [{name, method, compressedSize, size, localOffset}] */
async function listZipEntries(reader, totalSize) {
  if (totalSize < 22) throw new Error('File quá nhỏ, không phải file IPA/zip hợp lệ');
  const tailLen = Math.min(totalSize, 22 + 65536);
  const tail = await zipReadExact(reader, totalSize - tailLen, tailLen);
  let eocdPos = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (zipU32(tail, i) === 0x06054b50) { eocdPos = i; break; }
  }
  if (eocdPos === -1) {
    throw new Error('Không tìm thấy cấu trúc zip (thiếu End of Central Directory) — file không phải IPA hợp lệ');
  }
  let entryCount = zipU16(tail, eocdPos + 10);
  let cdSize = zipU32(tail, eocdPos + 12);
  let cdOffset = zipU32(tail, eocdPos + 16);

  if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const eocdAbs = totalSize - tailLen + eocdPos;
    if (eocdAbs < 20) throw new Error('ZIP64 locator bị thiếu');
    const loc = await zipReadExact(reader, eocdAbs - 20, 20);
    if (zipU32(loc, 0) !== 0x07064b50) throw new Error('ZIP64 locator không hợp lệ');
    const eocd64 = await zipReadExact(reader, zipU64(loc, 8), 56);
    if (zipU32(eocd64, 0) !== 0x06064b50) throw new Error('ZIP64 EOCD không hợp lệ');
    entryCount = zipU64(eocd64, 32);
    cdSize = zipU64(eocd64, 40);
    cdOffset = zipU64(eocd64, 48);
  }
  if (entryCount > ZIP_MAX_ENTRIES) {
    throw new Error('File zip có quá nhiều mục (' + entryCount + '), vượt giới hạn an toàn ' + ZIP_MAX_ENTRIES);
  }
  if (cdSize > ZIP_MAX_CENTRAL_DIR) {
    throw new Error('Central directory của zip quá lớn, từ chối vì an toàn');
  }
  if (cdOffset + cdSize > totalSize) {
    throw new Error('Central directory nằm ngoài file — file IPA hỏng');
  }

  const cd = await zipReadExact(reader, cdOffset, cdSize);
  const entries = [];
  let p = 0;
  let totalUncompressed = 0;
  let totalCompressed = 0;
  for (let i = 0; i < entryCount; i++) {
    if (p + 46 > cd.length || zipU32(cd, p) !== 0x02014b50) {
      throw new Error('Central directory hỏng tại mục thứ ' + (i + 1));
    }
    const method = zipU16(cd, p + 10);
    let compressedSize = zipU32(cd, p + 20);
    let size = zipU32(cd, p + 24);
    const nameLen = zipU16(cd, p + 28);
    const extraLen = zipU16(cd, p + 30);
    const commentLen = zipU16(cd, p + 32);
    let localOffset = zipU32(cd, p + 42);
    const name = new TextDecoder('utf-8')
      .decode(cd.subarray(p + 46, p + 46 + nameLen));
    let ep = p + 46 + nameLen;
    const extraEnd = ep + extraLen;
    while (ep + 4 <= extraEnd) {
      const tag = zipU16(cd, ep);
      const len = zipU16(cd, ep + 2);
      if (tag === 0x0001) {
        let q = ep + 4;
        if (size === 0xffffffff) { size = zipU64(cd, q); q += 8; }
        if (compressedSize === 0xffffffff) { compressedSize = zipU64(cd, q); q += 8; }
        if (localOffset === 0xffffffff) { localOffset = zipU64(cd, q); q += 8; }
      }
      ep += 4 + len;
    }
    if (isUnsafePath(name)) {
      throw new Error('File zip chứa đường dẫn nguy hiểm: ' + name);
    }
    totalUncompressed += size;
    totalCompressed += compressedSize;
    entries.push({ name, method, compressedSize, size, localOffset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  if (totalUncompressed > ZIP_MAX_TOTAL_UNCOMPRESSED) {
    throw new Error('Tổng dung lượng giải nén vượt giới hạn an toàn (nghi zip bomb)');
  }
  if (totalCompressed > 0 && totalUncompressed / totalCompressed > ZIP_MAX_RATIO &&
      totalUncompressed > 100 * 1024 * 1024) {
    throw new Error('Tỉ lệ nén bất thường (nghi zip bomb), từ chối xử lý');
  }
  return entries;
}

async function zipEntryDataOffset(reader, entry) {
  const header = await zipReadExact(reader, entry.localOffset, 30);
  if (zipU32(header, 0) !== 0x04034b50) {
    throw new Error('Local header hỏng tại ' + entry.name);
  }
  return entry.localOffset + 30 + zipU16(header, 26) + zipU16(header, 28);
}

/** Trích một mục nhỏ ra Uint8Array với trần cứng. */
async function extractZipEntry(reader, entry, maxBytes) {
  if (entry.size > maxBytes) {
    throw new Error('Mục ' + entry.name + ' quá lớn (' + entry.size +
      ' byte), vượt giới hạn ' + maxBytes);
  }
  if (entry.compressedSize > maxBytes * 2 + 1024 * 1024) {
    throw new Error('Dữ liệu nén của ' + entry.name + ' quá lớn');
  }
  const dataOffset = await zipEntryDataOffset(reader, entry);
  const compressed = await zipReadExact(reader, dataOffset, entry.compressedSize);
  if (entry.method === 0) return compressed;
  if (entry.method === 8) return inflateRawBytes(compressed, maxBytes);
  throw new Error('Phương thức nén zip không hỗ trợ: ' + entry.method);
}

/** Đọc tối đa maxBytes byte đầu của một mục (vd header Mach-O của file
    thực thi rất lớn) mà không giải nén toàn bộ. */
async function extractZipEntryPrefix(reader, entry, maxBytes) {
  const dataOffset = await zipEntryDataOffset(reader, entry);
  if (entry.method === 0) {
    return zipReadExact(reader, dataOffset, Math.min(entry.size, maxBytes));
  }
  if (entry.method !== 8) {
    throw new Error('Phương thức nén zip không hỗ trợ: ' + entry.method);
  }
  // Dữ liệu nén của vài byte đầu nằm ở đầu stream; đọc một đoạn nén giới hạn
  // rồi giải nén dần, dừng ngay khi đủ byte cần.
  const compLen = Math.min(entry.compressedSize, 256 * 1024);
  const compressed = await zipReadExact(reader, dataOffset, compLen);
  const stream = new Blob([compressed]).stream()
    .pipeThrough(new DecompressionStream('deflate-raw'));
  const streamReader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await streamReader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
  } catch (err) {
    if (total === 0) throw err; // đoạn nén bị cắt giữa chừng là bình thường
  } finally {
    await streamReader.cancel().catch(() => {});
  }
  const out = new Uint8Array(Math.min(total, maxBytes));
  let p = 0;
  for (const c of chunks) {
    const take = Math.min(c.length, out.length - p);
    out.set(c.subarray(0, take), p);
    p += take;
    if (p >= out.length) break;
  }
  return out;
}

/* ===== src/lib/png.js ===== */
/* PNG: CRC32, đóng gói lại, và chuyển icon tối ưu của Apple (CgBI — IDAT
   raw-deflate, thứ tự kênh BGRA, alpha premultiplied) thành PNG chuẩn mà
   trình duyệt hiển thị được. Port từ server/lib/png.js sang Web API;
   không chuyển được thì trả null. */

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

/* ===== src/lib/qr.js ===== */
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

/* ===== src/lib/ipa.js ===== */
/* Phân tích IPA qua range reader (trình duyệt: File.slice; Worker: R2
   range get; test: bộ nhớ): metadata Info.plist, tóm tắt
   embedded.mobileprovision, icon, kiến trúc Mach-O của file thực thi.
   Port từ server/lib/ipa.js; lỗi đều là câu tiếng Việt cụ thể. */



const IPA_MAX_PLIST = 8 * 1024 * 1024;
const IPA_MAX_PROVISION = 8 * 1024 * 1024;
const IPA_MAX_ICON = 16 * 1024 * 1024;

function classifyProvision(prov) {
  if (!prov) return null;
  const entitlements = prov.Entitlements || {};
  let type = 'Không xác định';
  if (prov.ProvisionsAllDevices) type = 'Enterprise (In-House)';
  else if (Array.isArray(prov.ProvisionedDevices) && prov.ProvisionedDevices.length > 0) {
    type = entitlements['get-task-allow'] ? 'Development' : 'Ad Hoc';
  } else if (entitlements['get-task-allow']) type = 'Development';
  else type = 'App Store / Distribution';
  const appId = entitlements['application-identifier'] || '';
  const dot = appId.indexOf('.');
  return {
    name: prov.Name || null,
    teamName: prov.TeamName || null,
    teamId: Array.isArray(prov.TeamIdentifier) ? prov.TeamIdentifier[0]
      : (prov.TeamIdentifier || null),
    type,
    createdAt: prov.CreationDate instanceof Date ? prov.CreationDate.toISOString() : null,
    expiresAt: prov.ExpirationDate instanceof Date ? prov.ExpirationDate.toISOString() : null,
    provisionedDevices: Array.isArray(prov.ProvisionedDevices)
      ? prov.ProvisionedDevices.length : 0,
    provisionsAllDevices: !!prov.ProvisionsAllDevices,
    applicationIdentifier: appId || null,
    bundleIdPattern: dot !== -1 ? appId.slice(dot + 1) : null,
    getTaskAllow: !!entitlements['get-task-allow'],
  };
}

function provisionWarnings(provInfo, bundleId) {
  const warnings = [];
  if (!provInfo) {
    warnings.push('Không tìm thấy embedded.mobileprovision — IPA có thể chưa ký ' +
      'hoặc đã bị gỡ chữ ký, iPhone sẽ không cài trực tiếp từ Safari được.');
    return warnings;
  }
  if (provInfo.expiresAt) {
    const exp = new Date(provInfo.expiresAt);
    const days = Math.floor((exp - Date.now()) / 86400000);
    if (days < 0) {
      warnings.push('Provisioning profile đã hết hạn ngày ' +
        exp.toISOString().slice(0, 10) + ' — iPhone sẽ từ chối cài/mở app.');
    } else if (days <= 7) {
      warnings.push('Provisioning profile sắp hết hạn sau ' + days +
        ' ngày (' + exp.toISOString().slice(0, 10) + ').');
    }
  }
  if (provInfo.type === 'App Store / Distribution') {
    warnings.push('Provisioning dạng App Store/Distribution không cài OTA trực ' +
      'tiếp được; cần chứng chỉ Enterprise hoặc Ad Hoc có đăng ký UDID của máy.');
  }
  if (provInfo.type === 'Ad Hoc' || provInfo.type === 'Development') {
    warnings.push('Provisioning ' + provInfo.type + ' chỉ cài được trên ' +
      provInfo.provisionedDevices + ' thiết bị đã đăng ký UDID trong profile.');
  }
  if (bundleId && provInfo.bundleIdPattern && provInfo.bundleIdPattern !== '*' &&
      !provInfo.bundleIdPattern.endsWith('.*') &&
      provInfo.bundleIdPattern !== bundleId) {
    warnings.push('Bundle ID của app (' + bundleId + ') không khớp provisioning (' +
      provInfo.bundleIdPattern + ') — cài đặt có thể thất bại.');
  }
  return warnings;
}

/* Kiến trúc từ header Mach-O (chỉ cần vài chục byte đầu file thực thi). */
function machOArchitectures(head) {
  if (!head || head.length < 8) return [];
  const view = new DataView(head.buffer, head.byteOffset, head.byteLength);
  const nameOf = (cpuType, cpuSubtype) => {
    if (cpuType === 0x0100000c) return (cpuSubtype & 0xff) === 2 ? 'arm64e' : 'arm64';
    if (cpuType === 0x01000007) return 'x86_64';
    if (cpuType === 12) return 'arm';
    if (cpuType === 7) return 'i386';
    return null;
  };
  const magicBE = view.getUint32(0, false);
  const archs = [];
  if (magicBE === 0xcafebabe || magicBE === 0xcafebabf) {
    // Fat binary: nfat_arch + từng fat_arch (cputype, cpusubtype, ...) big-endian
    const count = Math.min(view.getUint32(4, false), 16);
    const entrySize = magicBE === 0xcafebabf ? 32 : 20;
    for (let i = 0; i < count; i++) {
      const p = 8 + i * entrySize;
      if (p + 8 > head.length) break;
      const name = nameOf(view.getUint32(p, false), view.getUint32(p + 4, false));
      if (name && !archs.includes(name)) archs.push(name);
    }
    return archs;
  }
  // Mach-O mỏng: magic theo endian của file
  const magicLE = view.getUint32(0, true);
  let little = null;
  if (magicLE === 0xfeedfacf || magicLE === 0xfeedface) little = true;
  else if (magicBE === 0xfeedfacf || magicBE === 0xfeedface) little = false;
  if (little === null) return [];
  const name = nameOf(view.getUint32(4, little), view.getUint32(8, little));
  return name ? [name] : [];
}

/** Phân tích IPA. reader(offset, length) -> Promise<Uint8Array>.
    Trả {name, bundleId, version, build, minIos, appDir, entryCount,
    provision, provisionError, warnings, icon (Uint8Array|null), architectures} */
async function analyzeIpa(reader, totalSize) {
  const entries = await listZipEntries(reader, totalSize);
  const byName = new Map(entries.map((e) => [e.name, e]));
  const infoEntry = entries.find((e) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(e.name));
  if (!infoEntry) {
    throw new Error('File không phải IPA hợp lệ: không tìm thấy ' +
      'Payload/<TênApp>.app/Info.plist bên trong');
  }
  const appDir = infoEntry.name.slice(0, -'Info.plist'.length);
  let info;
  try {
    info = parsePlist(await extractZipEntry(reader, infoEntry, IPA_MAX_PLIST));
  } catch (err) {
    throw new Error('Không đọc được Info.plist của app: ' + err.message);
  }
  const bundleId = info.CFBundleIdentifier || null;
  if (!bundleId) throw new Error('Info.plist thiếu CFBundleIdentifier — IPA không hợp lệ');
  const name = info.CFBundleDisplayName || info.CFBundleName ||
    appDir.split('/')[1].replace(/\.app$/, '');

  let provision = null;
  let provisionError = null;
  const provEntry = byName.get(appDir + 'embedded.mobileprovision');
  if (provEntry) {
    try {
      provision = classifyProvision(parseEmbeddedPlist(
        await extractZipEntry(reader, provEntry, IPA_MAX_PROVISION)));
    } catch (err) {
      provisionError = 'Không đọc được embedded.mobileprovision: ' + err.message;
    }
  }

  const iconCandidates = [];
  const declared = info.CFBundleIcons && info.CFBundleIcons.CFBundlePrimaryIcon &&
    info.CFBundleIcons.CFBundlePrimaryIcon.CFBundleIconFiles;
  if (Array.isArray(declared)) {
    for (const base of declared) {
      iconCandidates.push(base + '@3x.png', base + '@2x.png', base + '.png', base);
    }
  }
  iconCandidates.push(
    'AppIcon60x60@3x.png', 'AppIcon60x60@2x.png', 'AppIcon76x76@2x~ipad.png',
    'AppIcon83.5x83.5@2x~ipad.png', 'Icon-60@2x.png', 'Icon.png', 'icon.png');
  let icon = null;
  for (const candidate of iconCandidates) {
    const entry = byName.get(appDir + candidate);
    if (entry && entry.size <= IPA_MAX_ICON) {
      try {
        icon = await normalizeIcon(
          await extractZipEntry(reader, entry, IPA_MAX_ICON));
      } catch { icon = null; }
      if (icon) break;
    }
  }

  let architectures = [];
  const execName = info.CFBundleExecutable;
  if (execName && byName.has(appDir + execName)) {
    try {
      const head = await extractZipEntryPrefix(
        reader, byName.get(appDir + execName), 512);
      architectures = machOArchitectures(head);
    } catch { architectures = []; }
  }

  return {
    name: String(name),
    bundleId: String(bundleId),
    version: String(info.CFBundleShortVersionString || info.CFBundleVersion || '0'),
    build: info.CFBundleVersion ? String(info.CFBundleVersion) : null,
    minIos: info.MinimumOSVersion ? String(info.MinimumOSVersion) : null,
    appDir,
    entryCount: entries.length,
    provision,
    provisionError,
    warnings: provisionWarnings(provision, bundleId),
    icon,
    architectures,
  };
}

/* ===== src/lib/mediafire.js ===== */
/* Lưu IPA trên MediaFire (không cần R2, không cần tài khoản/chứng chỉ
   MediaFire trong code): người dùng tự tải .ipa lên tài khoản MediaFire của
   họ, đặt công khai rồi dán link file vào web. Worker phân tích link, lấy
   link tải trực tiếp từ trang file công khai của MediaFire tại thời điểm
   yêu cầu (link trực tiếp có thể hết hạn nên không lưu lâu), phân tích IPA
   bằng range read và proxy file cho iOS qua manifest.
   Tải file LÊN MediaFire qua web này KHÔNG được triển khai: việc đó cần
   thông tin đăng nhập/API của tài khoản MediaFire đặt làm secret của
   Worker, hiện không có và không được xin qua chat. */

const MEDIAFIRE_QUICKKEY_RE = /^[A-Za-z0-9]{8,32}$/;
const MEDIAFIRE_PAGE_MAX_BYTES = 2 * 1024 * 1024;
const MEDIAFIRE_ANALYSIS_MAX_READ = 64 * 1024 * 1024;
const MEDIAFIRE_DIRECT_TTL_MS = 5 * 60 * 1000;
const MEDIAFIRE_ANALYSIS_TTL_MS = 10 * 60 * 1000;
const MEDIAFIRE_UA =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) ' +
  'AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1';

function mediaFireError(status, message) {
  return Object.assign(new Error(message), { status });
}

/** Phân tích link file MediaFire. Trả {quickkey, fileUrl} hoặc ném lỗi
    tiếng Việt cụ thể (status 400). Chỉ nhận trang file công khai dạng
    mediafire.com/file/<quickkey>/... và /download/<quickkey>/... */
function parseMediaFireUrl(input) {
  const value = typeof input === 'string' ? input.trim() : '';
  if (!value || value.length > 2048 || /[\s<>"']/.test(value)) {
    throw mediaFireError(400, 'Link MediaFire không hợp lệ');
  }
  let url;
  try { url = new URL(value); } catch {
    throw mediaFireError(400, 'Link MediaFire không phải địa chỉ hợp lệ');
  }
  if (url.protocol !== 'https:') {
    throw mediaFireError(400, 'Link MediaFire phải là địa chỉ HTTPS');
  }
  const host = url.hostname.toLowerCase();
  if (host !== 'mediafire.com' && host !== 'www.mediafire.com') {
    throw mediaFireError(400,
      'Đây không phải link MediaFire (chỉ nhận mediafire.com)');
  }
  if (url.username || url.password) {
    throw mediaFireError(400, 'Link MediaFire không được chứa tài khoản/mật khẩu');
  }
  if (url.port && url.port !== '443') {
    throw mediaFireError(400, 'Link MediaFire có cổng lạ, không nhận');
  }
  const segments = url.pathname.split('/').filter(Boolean)
    .map((s) => { try { return decodeURIComponent(s); } catch { return s; } });
  if (segments[0] === 'folder' || url.hash.startsWith('#')) {
    throw mediaFireError(400,
      'Đây là link thư mục MediaFire — hãy mở thư mục, chọn đúng file .ipa ' +
      'rồi sao chép link của file đó');
  }
  if (segments[0] !== 'file' && segments[0] !== 'download') {
    throw mediaFireError(400,
      'Link MediaFire phải là link file dạng ' +
      'https://www.mediafire.com/file/<mã-file>/ten-file.ipa/file');
  }
  const quickkey = segments[1] || '';
  if (!MEDIAFIRE_QUICKKEY_RE.test(quickkey)) {
    throw mediaFireError(400, 'Mã file (quickkey) trong link MediaFire không hợp lệ');
  }
  for (const seg of segments.slice(2)) {
    if (seg === '..' || seg.includes('/') || seg.includes('\\') ||
        /[\u0000-\u001f\u007f]/.test(seg)) {
      throw mediaFireError(400, 'Link MediaFire chứa đoạn đường dẫn không hợp lệ');
    }
  }
  return {
    quickkey,
    fileUrl: 'https://www.mediafire.com/file/' + quickkey + '/file',
  };
}

function isMediaFireDirectHost(hostname) {
  return /^download\d*\.mediafire\.com$/i.test(hostname || '');
}

/** Kiểm tra một địa chỉ có phải link tải trực tiếp của MediaFire không. */
function validateMediaFireDirectUrl(value) {
  let url;
  try { url = new URL(value); } catch { return null; }
  if (url.protocol !== 'https:' || !isMediaFireDirectHost(url.hostname) ||
      url.username || url.password) return null;
  return url.toString();
}

function decodeHtmlEntitiesBasic(s) {
  return String(s)
    .replace(/&amp;/g, '&').replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>');
}

/** Trích link tải trực tiếp download*.mediafire.com từ HTML trang file.
    Trả null nếu không thấy (trang xóa/riêng tư/captcha đổi cấu trúc...). */
function extractMediaFireDirectLink(html) {
  const text = String(html || '').replace(/\\\//g, '/');
  const re = /https:\/\/download\d*\.mediafire\.com\/[^\s"'<>\\]+/gi;
  let match;
  while ((match = re.exec(text)) !== null) {
    const candidate = validateMediaFireDirectUrl(
      decodeHtmlEntitiesBasic(match[0]).replace(/[),.;]+$/, ''));
    if (candidate) return candidate;
  }
  return null;
}

/** Phân loại trang file không có link tải để báo lỗi đúng nguyên nhân. */
function classifyMediaFirePage(html, httpStatus) {
  const text = String(html || '').toLowerCase();
  if (httpStatus === 404 || text.includes('invalid or deleted file') ||
      text.includes('file has been removed') ||
      text.includes('this file has been deleted') ||
      text.includes('the file you requested has been deleted')) {
    return mediaFireError(404,
      'File MediaFire không tồn tại hoặc đã bị xóa. Hãy kiểm tra lại link ' +
      'và chắc chắn file vẫn còn trong tài khoản MediaFire của bạn.');
  }
  if (text.includes('set to private') || text.includes('this file is private') ||
      text.includes('you do not have permission') ||
      text.includes('permission to access this file')) {
    return mediaFireError(403,
      'File MediaFire đang để riêng tư (private). Hãy đặt file ở chế độ ' +
      'công khai (public/anyone with the link) rồi dán lại link.');
  }
  if (text.includes('password protected') || text.includes('enter password') ||
      text.includes('file is password')) {
    return mediaFireError(403,
      'File MediaFire được bảo vệ bằng mật khẩu nên web không tải được. ' +
      'Hãy bỏ mật khẩu của file rồi dán lại link.');
  }
  if (text.includes('captcha') || text.includes('verify you are human') ||
      text.includes('are you a robot') || text.includes('cf-challenge') ||
      text.includes('just a moment')) {
    return mediaFireError(502,
      'MediaFire đang yêu cầu xác minh (captcha) nên web chưa lấy được link ' +
      'tải. Hãy thử lại sau ít phút.');
  }
  return mediaFireError(502,
    'Không lấy được link tải trực tiếp từ trang MediaFire (trang có thể đã ' +
    'đổi cấu trúc). Hãy chắc chắn link là file công khai rồi thử lại.');
}

async function readBodyCapped(response, maxBytes) {
  if (!response.body) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw mediaFireError(502, 'Trang MediaFire trả về dữ liệu quá lớn');
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) { out.set(c, pos); pos += c.length; }
  return out;
}

/* Cache ngắn hạn trong isolate: link trực tiếp của MediaFire có thể hết hạn
   nên chỉ giữ tối đa 5 phút; phân tích giữ 10 phút để trang cài/icon dùng lại. */
const mediaFireDirectCache = new Map();
const mediaFireAnalysisCache = new Map();
function cacheGet(map, key, ttlMs) {
  const entry = map.get(key);
  if (!entry) return null;
  if (Date.now() - entry.at > ttlMs) { map.delete(key); return null; }
  return entry.value;
}
function cacheSet(map, key, value) {
  if (map.size > 200) map.clear();
  map.set(key, { at: Date.now(), value });
}

/** Lấy link tải trực tiếp hiện hành cho quickkey (fetch trang file công khai).
    fetchFn tiêm được để test bằng mock, mặc định dùng fetch toàn cục. */
async function resolveMediaFireDirect(quickkey, fetchFn) {
  if (!MEDIAFIRE_QUICKKEY_RE.test(quickkey || '')) {
    throw mediaFireError(400, 'Mã file (quickkey) MediaFire không hợp lệ');
  }
  const cached = cacheGet(mediaFireDirectCache, quickkey, MEDIAFIRE_DIRECT_TTL_MS);
  if (cached) return cached;
  const doFetch = fetchFn || ((...args) => fetch(...args));
  let response;
  try {
    response = await doFetch(
      'https://www.mediafire.com/file/' + quickkey + '/file', {
        redirect: 'follow',
        headers: { 'User-Agent': MEDIAFIRE_UA, Accept: 'text/html' },
      });
  } catch {
    throw mediaFireError(502,
      'Không kết nối được tới MediaFire để lấy link tải. Hãy thử lại sau.');
  }
  // Một số link /download/ chuyển hướng thẳng tới máy chủ tải.
  const finalDirect = response.url
    ? validateMediaFireDirectUrl(response.url) : null;
  let directUrl = finalDirect;
  if (!directUrl) {
    const html = new TextDecoder('utf-8', { fatal: false })
      .decode(await readBodyCapped(response, MEDIAFIRE_PAGE_MAX_BYTES));
    directUrl = extractMediaFireDirectLink(html);
    if (!directUrl) throw classifyMediaFirePage(html, response.status);
  } else if (response.body) {
    await response.body.cancel().catch(() => {});
  }
  let fileName = null;
  try {
    const last = new URL(directUrl).pathname.split('/').filter(Boolean).pop();
    if (last) fileName = decodeURIComponent(last);
  } catch { fileName = null; }
  const resolved = { directUrl, fileName };
  cacheSet(mediaFireDirectCache, quickkey, resolved);
  return resolved;
}

/** Fetch link trực tiếp với chuyển hướng thủ công, chỉ cho phép ở lại
    máy chủ download*.mediafire.com (chống biến Worker thành open proxy). */
async function fetchMediaFireDirect(directUrl, init, fetchFn) {
  const doFetch = fetchFn || ((...args) => fetch(...args));
  let current = validateMediaFireDirectUrl(directUrl);
  if (!current) {
    throw mediaFireError(502, 'Link tải trực tiếp của MediaFire không hợp lệ');
  }
  for (let hop = 0; hop <= 5; hop++) {
    const response = await doFetch(current, { ...init, redirect: 'manual' });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (response.body) await response.body.cancel().catch(() => {});
      if (!location) return response;
      const next = validateMediaFireDirectUrl(new URL(location, current).toString());
      if (!next) {
        throw mediaFireError(502,
          'MediaFire chuyển hướng tới máy chủ lạ, web từ chối tải tiếp');
      }
      current = next;
      continue;
    }
    return response;
  }
  throw mediaFireError(502, 'MediaFire chuyển hướng quá nhiều lần');
}

/** Phân tích IPA trên MediaFire bằng range read qua link trực tiếp.
    Ném lỗi có status khi không phân tích được (trang cài sẽ dùng phương án
    dự phòng nhập tay Bundle ID/tên/phiên bản). */
async function analyzeMediaFireIpa(quickkey, fetchFn) {
  const cached = cacheGet(
    mediaFireAnalysisCache, quickkey, MEDIAFIRE_ANALYSIS_TTL_MS);
  if (cached) return cached;
  const { directUrl, fileName } = await resolveMediaFireDirect(quickkey, fetchFn);
  // Dò tổng dung lượng + khả năng Range bằng một yêu cầu 1 byte.
  const probe = await fetchMediaFireDirect(directUrl, {
    headers: { 'User-Agent': MEDIAFIRE_UA, Range: 'bytes=0-0' },
  }, fetchFn);
  let totalSize = null;
  if (probe.status === 206) {
    const range = probe.headers.get('content-range') || '';
    const m = /\/(\d+)\s*$/.exec(range);
    if (m) totalSize = parseInt(m[1], 10);
  }
  if (probe.body) await probe.body.cancel().catch(() => {});
  if (!totalSize || !Number.isFinite(totalSize) || totalSize < 22) {
    throw mediaFireError(502,
      'Máy chủ tải của MediaFire không hỗ trợ đọc theo khoảng (Range) ' +
      'nên web không phân tích tự động được file này');
  }
  let bytesRead = 0;
  const reader = async (offset, length) => {
    if (!Number.isInteger(offset) || !Number.isInteger(length) ||
        offset < 0 || length < 0 || offset + length > totalSize) {
      throw new Error('Khoảng đọc IPA nằm ngoài file');
    }
    bytesRead += length;
    if (bytesRead > MEDIAFIRE_ANALYSIS_MAX_READ) {
      throw new Error('Phân tích IPA vượt giới hạn đọc ' +
        MEDIAFIRE_ANALYSIS_MAX_READ + ' byte');
    }
    const res = await fetchMediaFireDirect(directUrl, {
      headers: {
        'User-Agent': MEDIAFIRE_UA,
        Range: 'bytes=' + offset + '-' + (offset + length - 1),
      },
    }, fetchFn);
    if (res.status !== 206) {
      if (res.body) await res.body.cancel().catch(() => {});
      throw new Error('Máy chủ tải của MediaFire từ chối đọc theo khoảng ' +
        '(HTTP ' + res.status + ')');
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (bytes.length !== length) {
      throw new Error('Đọc thiếu dữ liệu IPA từ MediaFire');
    }
    return bytes;
  };
  const analysis = await analyzeIpa(reader, totalSize);
  const result = { ...analysis, size: totalSize, fileName };
  cacheSet(mediaFireAnalysisCache, quickkey, result);
  return result;
}

/* ===== src/client.js ===== */
/* Mã JS phía trình duyệt cho trang chủ, phục vụ tại /app.js.
   Dùng lõi window.LauIpaCore từ /core.js (cùng code phân tích với server).
   Lưu ý khi sửa: không dùng dấu backtick hay ${} trong chuỗi dưới đây. */
function appJsSource() {
  return `
(function () {
  'use strict';
  var core = window.LauIpaCore;
  var cfg = window.__LAUIPA__ || {};
  function $(id) { return document.getElementById(id); }
  function esc(s) { return core.escapeHtml(s); }
  function isHttpsUrl(s) {
    try { var u = new URL(s); return u.protocol === 'https:' && !!u.hostname; }
    catch (e) { return false; }
  }
  function copyText(text, btn) {
    function done() { if (btn) { var old = btn.textContent; btn.textContent = 'Đã sao chép'; setTimeout(function () { btn.textContent = old; }, 1600); } }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { window.prompt('Sao chép link này:', text); });
    } else { window.prompt('Sao chép link này:', text); }
  }
  function downloadBlob(name, content, type) {
    var blob = new Blob([content], { type: type });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }
  function qrHtml(link) {
    try { return '<div class="qr">' + core.qrSvg(link, 6) + '</div>'; }
    catch (e) { return '<p class="warn">' + esc(e.message) + '. Hãy sao chép link cài và mở bằng Safari trên iPhone.</p>'; }
  }
  function wireDrop(zoneId, inputId, onFile) {
    var zone = $(zoneId), input = $(inputId);
    if (!zone || !input) return;
    zone.addEventListener('click', function () { input.click(); });
    input.addEventListener('change', function () {
      if (input.files && input.files[0]) onFile(input.files[0]);
    });
    ['dragover', 'dragenter'].forEach(function (ev) {
      zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.add('drag'); });
    });
    ['dragleave', 'drop'].forEach(function (ev) {
      zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.remove('drag'); });
    });
    zone.addEventListener('drop', function (e) {
      var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) onFile(f);
    });
  }

  // ---------- 1. Phân tích IPA tại trình duyệt ----------
  var lastAnalysis = null;
  wireDrop('an-drop', 'an-file', function (file) { analyze(file); });
  function analyze(file) {
    $('an-error').textContent = '';
    $('an-result').innerHTML = '<p class="muted">Đang phân tích ' + esc(file.name) +
      ' (' + esc(core.formatBytes(file.size)) + ')…</p>';
    var reader = function (offset, length) {
      return file.slice(offset, offset + length).arrayBuffer()
        .then(function (buf) { return new Uint8Array(buf); });
    };
    core.analyzeIpa(reader, file.size).then(function (info) {
      lastAnalysis = info;
      var iconHtml = info.icon
        ? '<img class="app-icon" alt="Icon" src="data:image/png;base64,' + core.bytesToBase64(info.icon) + '">'
        : '<div class="app-icon placeholder">IPA</div>';
      var prov = info.provision;
      var rows = [
        ['Tên app', info.name],
        ['Bundle ID', info.bundleId],
        ['Phiên bản', info.version + (info.build ? ' (build ' + info.build + ')' : '')],
        ['iOS tối thiểu', info.minIos ? 'iOS ' + info.minIos + '+' : 'không rõ'],
        ['Kiến trúc', info.architectures.length ? info.architectures.join(', ') : 'không đọc được'],
        ['Dung lượng file', core.formatBytes(file.size)],
        ['Provisioning', prov ? prov.type : (info.provisionError || 'không có (IPA có thể chưa ký)')],
      ];
      if (prov) {
        rows.push(['Team', (prov.teamName || '') + (prov.teamId ? ' (' + prov.teamId + ')' : '')]);
        rows.push(['Provisioning hết hạn', prov.expiresAt ? prov.expiresAt.slice(0, 10) : 'không rõ']);
        if (prov.provisionedDevices) rows.push(['Thiết bị đã đăng ký', String(prov.provisionedDevices) + ' UDID']);
      }
      var table = '<table>' + rows.map(function (r) {
        return '<tr><th>' + esc(r[0]) + '</th><td>' + esc(r[1]) + '</td></tr>';
      }).join('') + '</table>';
      var warns = info.warnings && info.warnings.length
        ? '<div class="warn"><strong>Lưu ý:</strong><ul>' +
          info.warnings.map(function (w) { return '<li>' + esc(w) + '</li>'; }).join('') +
          '</ul></div>' : '';
      $('an-result').innerHTML = '<div class="result">' + iconHtml +
        '<div style="flex:1;min-width:240px">' + table + '</div></div>' + warns +
        '<p class="muted small">Đã tự điền tên/Bundle ID/phiên bản xuống mục 2. ' +
        'Nếu IPA này đã host HTTPS, dán link vào mục 2 để tạo link cài; ' +
        'muốn lưu file thì tải lên MediaFire của bạn rồi dán link ở mục 3.</p>';
      $('f-name').value = info.name;
      $('f-bid').value = info.bundleId;
      $('f-version').value = info.version;
    }).catch(function (err) {
      $('an-result').innerHTML = '';
      $('an-error').textContent = err.message || String(err);
    });
  }

  // ---------- 2. Tạo link cài từ IPA đã host HTTPS ----------
  $('f-create').addEventListener('click', function () {
    var ipa = $('f-ipa').value.trim();
    var name = $('f-name').value.trim();
    var bid = $('f-bid').value.trim();
    var version = $('f-version').value.trim();
    var icon = $('f-icon').value.trim();
    var err = '';
    if (!isHttpsUrl(ipa)) err = 'Link IPA phải là địa chỉ HTTPS trực tiếp tới file .ipa.';
    else if (!name) err = 'Hãy nhập tên app (hoặc phân tích file IPA ở mục 1 để tự điền).';
    else if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(bid)) err = 'Bundle ID không hợp lệ.';
    else if (!version) err = 'Hãy nhập phiên bản.';
    else if (icon && !isHttpsUrl(icon)) err = 'Link icon phải là HTTPS (hoặc để trống).';
    $('f-error').textContent = err;
    if (err) { $('f-result').innerHTML = ''; return; }
    var params = new URLSearchParams({ ipa: ipa, bid: bid, name: name, version: version });
    if (icon) params.set('icon', icon);
    var manifestUrl = window.location.origin + '/manifest.plist?' + params.toString();
    var itms = core.buildItmsLink(manifestUrl);
    var manifest = core.buildManifestPlist({
      ipaUrl: ipa, iconUrl: icon || null, bundleId: bid, version: version, name: name,
    });
    $('f-result').innerHTML = '<p class="muted">Đang tạo link cài rút gọn cho mã QR…</p>';
    // Link itms-services đầy đủ thường vượt sức chứa QR (~213 byte) nên QR mã
    // hóa link rút gọn /s/<token> do máy chủ tạo; trang đó dẫn tới nút cài.
    fetch('/api/short-link', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ipa: ipa, bid: bid, name: name, version: version, icon: icon }),
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok) throw new Error(body.error || ('Lỗi ' + res.status));
        return body;
      });
    }).catch(function () { return null; }).then(function (short) {
      var shortUrl = short && short.shortUrl;
      var qrTarget = shortUrl || itms;
      $('f-result').innerHTML =
        '<p class="muted">Mở link này bằng <strong>Safari trên iPhone</strong> rồi bấm Cài đặt, ' +
        'hoặc quét mã QR bằng iPhone:</p>' +
        '<div class="row" style="justify-content:center"><a class="btn primary big" href="' +
        esc(itms) + '">Cài đặt ' + esc(name) + '</a></div>' +
        qrHtml(qrTarget) +
        (shortUrl
          ? '<label>Link cài rút gọn (mã QR trỏ tới đây)<input readonly id="f-short" value="' + esc(shortUrl) + '"></label>'
          : '') +
        '<label>Link cài đặt (itms-services)<input readonly id="f-itms" value="' + esc(itms) + '"></label>' +
        '<label>Link manifest.plist<input readonly id="f-manifest" value="' + esc(manifestUrl) + '"></label>' +
        '<div class="row">' +
        (shortUrl ? '<button class="btn" id="f-copy-short">Sao chép link rút gọn</button>' : '') +
        '<button class="btn" id="f-copy-itms">Sao chép link cài</button>' +
        '<button class="btn" id="f-copy-manifest">Sao chép link manifest</button>' +
        '<button class="btn" id="f-dl-manifest">Tải manifest.plist</button>' +
        '<button class="btn" id="f-dl-page">Tải trang cài đặt tự host</button></div>' +
        '<p class="muted small">Trang cài đặt tự host là một file HTML chứa nút cài + QR, ' +
        'bạn đặt nó cùng manifest và IPA trên bất kỳ hosting HTTPS nào cũng được.</p>';
      if (shortUrl) $('f-copy-short').addEventListener('click', function () { copyText(shortUrl, this); });
      $('f-copy-itms').addEventListener('click', function () { copyText(itms, this); });
      $('f-copy-manifest').addEventListener('click', function () { copyText(manifestUrl, this); });
      $('f-dl-manifest').addEventListener('click', function () {
        downloadBlob('manifest.plist', manifest, 'text/x-plist');
      });
      $('f-dl-page').addEventListener('click', function () {
        var page = '<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">' +
          '<meta name="viewport" content="width=device-width, initial-scale=1">' +
          '<title>Cài đặt ' + esc(name) + '</title>' +
          '<style>body{font-family:system-ui,sans-serif;text-align:center;padding:24px}' +
          '.btn{display:inline-block;background:#e8590c;color:#fff;font-weight:700;' +
          'font-size:1.25rem;padding:14px 44px;border-radius:10px;text-decoration:none}</style>' +
          '</head><body><h1>' + esc(name) + '</h1>' +
          '<p>Phiên bản ' + esc(version) + ' · ' + esc(bid) + '</p>' +
          '<p><a class="btn" href="' + esc(itms) + '">Cài đặt</a></p>' + qrHtml(qrTarget) +
          '<p>Sau khi cài, nếu iPhone báo chưa tin cậy: Cài đặt → Cài đặt chung → ' +
          'VPN &amp; Quản lý thiết bị → chọn chứng chỉ → Tin cậy.</p></body></html>';
        downloadBlob('cai-dat-' + bid + '.html', page, 'text/html');
      });
    });
  });

  // ---------- 3. Lưu IPA trên MediaFire ----------
  var mfBtn = $('mf-create');
  if (mfBtn) mfBtn.addEventListener('click', function () {
    var link = $('mf-url').value.trim();
    $('mf-error').textContent = '';
    $('mf-result').innerHTML = '';
    try {
      if (core.parseMediaFireUrl) core.parseMediaFireUrl(link);
    } catch (e) {
      $('mf-error').textContent = e.message;
      return;
    }
    mfBtn.disabled = true;
    $('mf-result').innerHTML = '<p class="muted">Đang kiểm tra file trên MediaFire và phân tích IPA…</p>';
    fetch('/api/mediafire/resolve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: link }),
    }).then(function (res) {
      return res.json().then(function (body) {
        if (!res.ok) throw new Error(body.error || ('Lỗi ' + res.status));
        return body;
      });
    }).then(function (body) {
      var app = body.app;
      var head = app
        ? '<div class="result">' +
          (app.hasIcon ? '<img class="app-icon" alt="Icon" src="/mf/' + body.quickkey + '/icon.png">' : '') +
          '<div><strong>' + esc(app.name) + '</strong> ' + esc(app.version) + '<br>' +
          '<span class="muted small">' + esc(app.bundleId) + ' · ' +
          esc(core.formatBytes(app.size)) + '</span></div></div>' +
          (app.warnings && app.warnings.length
            ? '<div class="warn"><strong>Lưu ý:</strong><ul>' +
              app.warnings.map(function (w) { return '<li>' + esc(w) + '</li>'; }).join('') +
              '</ul></div>' : '')
        : '<div class="warn"><strong>Chưa phân tích tự động được file IPA này.</strong> ' +
          esc(body.analysisError || '') +
          ' Mở trang cài đặt để điền tên app/Bundle ID/phiên bản thủ công.</div>';
      $('mf-result').innerHTML = head +
        '<p class="muted">Trang cài đặt ngắn đã sẵn sàng — quét mã QR bằng iPhone ' +
        'hoặc mở link bằng Safari trên iPhone:</p>' +
        qrHtml(body.installUrl) +
        '<label>Link trang cài đặt<input readonly id="mf-link" value="' + esc(body.installUrl) + '"></label>' +
        '<div class="row"><a class="btn primary" href="' + esc(body.installUrl) + '">Mở trang cài đặt</a>' +
        '<button class="btn" id="mf-copy">Sao chép link</button></div>';
      $('mf-copy').addEventListener('click', function () { copyText(body.installUrl, this); });
    }).catch(function (err) {
      $('mf-result').innerHTML = '';
      $('mf-error').textContent = err.message || String(err);
    }).finally(function () { mfBtn.disabled = false; });
  });

  // ---------- 3b. Tùy chọn phụ: tải IPA lên kho R2 ----------
  if (cfg.r2Enabled) {
    var upFile = null, upCancelled = false, upSession = null;
    wireDrop('up-drop', 'up-file', function (file) {
      upFile = file;
      $('up-start').disabled = false;
      $('up-status').textContent = 'Đã chọn ' + file.name + ' (' +
        core.formatBytes(file.size) + ').';
      $('up-result').innerHTML = '';
    });
    $('up-cancel').addEventListener('click', function () { upCancelled = true; });
    $('up-start').addEventListener('click', function () {
      if (!upFile) return;
      if (upFile.size > cfg.maxIpaBytes) {
        $('up-status').textContent = 'File vượt giới hạn ' + core.formatBytes(cfg.maxIpaBytes) + '.';
        return;
      }
      upCancelled = false;
      $('up-start').disabled = true;
      $('up-cancel').hidden = false;
      $('up-progress-wrap').hidden = false;
      $('up-result').innerHTML = '';
      uploadToR2(upFile).then(function (app) {
        var pageUrl = window.location.origin + '/i/' + app.id;
        $('up-status').textContent = 'Tải lên xong. Trang cài đặt đã sẵn sàng.';
        $('up-result').innerHTML =
          '<div class="result">' +
          (app.hasIcon ? '<img class="app-icon" alt="Icon" src="/i/' + app.id + '/icon.png">' : '') +
          '<div><strong>' + esc(app.name) + '</strong> ' + esc(app.version) + '<br>' +
          '<span class="muted small">' + esc(app.bundleId) + ' · ' +
          esc(core.formatBytes(app.size)) + '</span></div></div>' +
          qrHtml(pageUrl) +
          '<label>Link trang cài đặt<input readonly id="up-link" value="' + esc(pageUrl) + '"></label>' +
          '<div class="row"><a class="btn primary" href="' + esc(pageUrl) + '">Mở trang cài đặt</a>' +
          '<button class="btn" id="up-copy">Sao chép link</button></div>' +
          (app.warnings && app.warnings.length
            ? '<div class="warn"><strong>Lưu ý:</strong><ul>' +
              app.warnings.map(function (w) { return '<li>' + esc(w) + '</li>'; }).join('') +
              '</ul></div>' : '');
        $('up-copy').addEventListener('click', function () { copyText(pageUrl, this); });
      }).catch(function (err) {
        $('up-status').textContent = err.message || String(err);
      }).finally(function () {
        $('up-start').disabled = !upFile;
        $('up-cancel').hidden = true;
        $('up-progress-wrap').hidden = true;
        $('up-progress').style.width = '0';
      });
    });
    function uploadToR2(file) {
      var session = null;
      return fetch('/api/uploads', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fileName: file.name, size: file.size,
          expiry: $('up-expiry').value,
          password: $('up-password').value || null,
        }),
      }).then(function (res) {
        return res.json().then(function (body) {
          if (!res.ok) throw new Error(body.error || ('Lỗi ' + res.status));
          return body;
        });
      }).then(function (created) {
        session = created;
        upSession = created;
        var partSize = created.partSize;
        var partCount = created.partCount;
        var parts = [];
        var chain = Promise.resolve();
        var sent = 0;
        function sendPart(i) {
          if (upCancelled) throw new Error('Đã hủy tải lên.');
          var start = i * partSize;
          var chunk = file.slice(start, Math.min(file.size, start + partSize));
          return fetch('/api/uploads/' + created.id + '/parts/' + (i + 1), {
            method: 'PUT', body: chunk,
          }).then(function (res) {
            return res.json().then(function (body) {
              if (!res.ok) throw new Error(body.error || ('Lỗi tải phần ' + (i + 1)));
              parts.push({ partNumber: body.partNumber, etag: body.etag });
              sent += chunk.size;
              var pct = Math.round((sent / file.size) * 100);
              $('up-progress').style.width = pct + '%';
              $('up-status').textContent = 'Đang tải lên… ' + pct + '% (' +
                core.formatBytes(sent) + ' / ' + core.formatBytes(file.size) + ')';
            });
          });
        }
        for (var i = 0; i < partCount; i++) {
          (function (idx) { chain = chain.then(function () { return sendPart(idx); }); })(i);
        }
        return chain.then(function () {
          if (upCancelled) throw new Error('Đã hủy tải lên.');
          $('up-status').textContent = 'Đang hoàn tất và phân tích IPA trên máy chủ…';
          return fetch('/api/uploads/' + created.id + '/complete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ parts: parts }),
          });
        }).then(function (res) {
          return res.json().then(function (body) {
            if (!res.ok) throw new Error(body.error || ('Lỗi ' + res.status));
            return body.app;
          });
        });
      }).catch(function (err) {
        if (session) {
          fetch('/api/uploads/' + session.id + '/abort', { method: 'POST' }).catch(function () {});
        }
        throw err;
      });
    }
  }

  // ---------- 4. UDID ----------
  if (cfg.r2Enabled) {
    var udidBtn = $('udid-start');
    if (udidBtn) udidBtn.addEventListener('click', function () {
      udidBtn.disabled = true;
      fetch('/api/udid/token', { method: 'POST' })
        .then(function (res) { return res.json(); })
        .then(function (body) {
          if (body.error) throw new Error(body.error);
          $('udid-result').innerHTML =
            '<p>Mở link này bằng <strong>Safari trên iPhone</strong> để cài profile ' +
            '(Cài đặt → Đã tải xuống hồ sơ → Cài đặt), hoặc quét mã QR:</p>' +
            qrHtml(body.profileUrl) +
            '<div class="row"><a class="btn primary" href="' + esc(body.profileUrl) +
            '">Tải profile lấy UDID</a></div>' +
            '<p class="muted" id="udid-wait">Đang chờ máy gửi UDID về…</p>';
          var tries = 0;
          var timer = setInterval(function () {
            tries++;
            if (tries > 120) { clearInterval(timer); return; }
            fetch('/api/udid/' + body.token).then(function (r) { return r.json(); })
              .then(function (entry) {
                if (entry && entry.udid) {
                  clearInterval(timer);
                  $('udid-wait').innerHTML = 'UDID của máy: <code id="udid-value">' +
                    esc(entry.udid) + '</code> ' +
                    '<button class="btn" id="udid-copy">Sao chép UDID</button>' +
                    (entry.product ? '<br><span class="muted small">' + esc(entry.product) +
                      (entry.version ? ' · iOS ' + esc(entry.version) : '') + '</span>' : '');
                  $('udid-copy').addEventListener('click', function () {
                    copyText(entry.udid, this);
                  });
                }
              }).catch(function () {});
          }, 3000);
        })
        .catch(function (err) {
          $('udid-result').innerHTML = '<p class="error">' + esc(err.message) + '</p>';
        })
        .finally(function () { udidBtn.disabled = false; });
    });
  } else {
    var dlBtn = $('udid-download');
    if (dlBtn) dlBtn.addEventListener('click', function () {
      var callback = $('udid-callback').value.trim();
      if (!isHttpsUrl(callback)) {
        $('udid-error').textContent = 'Địa chỉ callback phải là HTTPS.';
        return;
      }
      $('udid-error').textContent = '';
      window.location.href = '/udid.mobileconfig?callback=' + encodeURIComponent(callback);
    });
  }
})();
`;
}

/* ===== src/ui.js ===== */
/* Giao diện Lẩu IPA (tiếng Việt, mobile-first, không CDN ngoài).
   /core.js được ghép từ chính các hàm lib mà Worker dùng ở phía server,
   nên phân tích IPA trong trình duyệt và trên R2 dùng chung một lõi. */







/** Mã JS lõi chạy trong trình duyệt, ghép từ nguồn hàm thật của lib. */
function coreJsSource() {
  const consts = [
    ['EC_TABLE_M', EC_TABLE_M], ['ALIGNMENT', ALIGNMENT],
    ['REMAINDER_BITS', REMAINDER_BITS], ['GF_EXP', GF_EXP], ['GF_LOG', GF_LOG],
    ['ZIP_MAX_ENTRIES', ZIP_MAX_ENTRIES],
    ['ZIP_MAX_CENTRAL_DIR', ZIP_MAX_CENTRAL_DIR],
    ['ZIP_MAX_TOTAL_UNCOMPRESSED', ZIP_MAX_TOTAL_UNCOMPRESSED],
    ['ZIP_MAX_RATIO', ZIP_MAX_RATIO],
    ['IPA_MAX_PLIST', IPA_MAX_PLIST], ['IPA_MAX_PROVISION', IPA_MAX_PROVISION],
    ['IPA_MAX_ICON', IPA_MAX_ICON],
  ].map(([name, value]) => 'const ' + name + ' = ' + JSON.stringify(value) + ';')
    .join('\n');
  const mfRe = 'const MEDIAFIRE_QUICKKEY_RE = ' + MEDIAFIRE_QUICKKEY_RE.toString() + ';';
  const crcTable = 'const PNG_CRC_TABLE = new Int32Array(' +
    JSON.stringify(Array.from(PNG_CRC_TABLE)) + ');';
  const fns = [
    escapeHtml, escapeXml, formatBytes, bytesToBase64, base64ToBytes,
    inflateRawBytes, deflateZlibBytes, buildManifestPlist, buildItmsLink,
    buildMobileconfig, randomId,
    decodeXmlEntities, parseXmlPlist, parseBinaryPlist, parsePlist,
    parseEmbeddedPlist,
    zipU16, zipU32, zipU64, isUnsafePath, zipReadExact, listZipEntries,
    zipEntryDataOffset, extractZipEntry, extractZipEntryPrefix,
    crc32Bytes, pngChunk, isPng, isCgBI, concatBytes, convertCgBI, normalizeIcon,
    classifyProvision, provisionWarnings, machOArchitectures, analyzeIpa,
    gfMul, rsGenerator, rsRemainder, dataCapacity, encodeDataCodewords,
    interleaveWithEc, formatBits, versionBits, encodeMatrix, qrSvg,
    mediaFireError, parseMediaFireUrl,
  ].map((fn) => fn.toString()).join('\n');
  return '/* Lẩu IPA core — cùng lõi phân tích IPA/QR với phía server. */\n' +
    consts + '\n' + mfRe + '\n' + crcTable + '\n' + fns + '\n' +
    'globalThis.LauIpaCore = { analyzeIpa, encodeMatrix, qrSvg, parsePlist,\n' +
    '  parseEmbeddedPlist, buildManifestPlist, buildItmsLink, buildMobileconfig,\n' +
    '  formatBytes, escapeHtml, bytesToBase64, parseMediaFireUrl };\n';
}

const UI_CSS = `
:root{color-scheme:light dark;--accent:#e8590c;--border:#8886;--card:#8881}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;padding:16px;line-height:1.55}
main{max-width:860px;margin:0 auto;display:grid;gap:16px}
.topbar{max-width:860px;margin:0 auto 16px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}
.logo{font-size:1.4rem;font-weight:700}
.badge{border:1px solid var(--border);border-radius:999px;padding:2px 12px;font-size:.85rem}
.badge.on{border-color:#2b8a3e;color:#2b8a3e}
.card{border:1px solid var(--border);border-radius:14px;padding:20px}
.install-card{max-width:520px;margin:24px auto;text-align:center}
.app-icon{width:96px;height:96px;border-radius:22px;object-fit:cover}
.app-icon.placeholder{display:inline-flex;align-items:center;justify-content:center;background:var(--accent);color:#fff;font-weight:700;font-size:1.4rem}
.muted{opacity:.78}.small{font-size:.88rem}
.warn{background:#fab00522;border:1px solid #fab00588;border-radius:10px;padding:10px 14px;text-align:left}
.error{color:#e03131;font-weight:600}
.dropzone{border:2px dashed var(--border);border-radius:14px;padding:30px 16px;text-align:center;cursor:pointer}
.dropzone.drag{border-color:var(--accent);background:#e8590c14}
.dropzone.disabled{opacity:.55;cursor:not-allowed}
.row{display:flex;gap:10px;margin:12px 0;align-items:end;flex-wrap:wrap}
.row input[type=url],.row input[readonly],.row input[type=text]{flex:1;min-width:0}
label{display:grid;gap:4px;font-size:.92rem}
input,select{padding:10px;border:1px solid var(--border);border-radius:9px;font:inherit;background:transparent;color:inherit;min-width:0;width:100%}
.btn{display:inline-block;padding:10px 18px;border:1px solid var(--border);border-radius:10px;background:transparent;color:inherit;font:inherit;cursor:pointer;text-decoration:none;white-space:nowrap}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:700}
.btn.big{font-size:1.25rem;padding:14px 44px;margin:14px 0}
.btn.danger{color:#e03131}
.btn[disabled]{opacity:.5;cursor:not-allowed}
.progress{height:14px;border:1px solid var(--border);border-radius:8px;overflow:hidden}
.progress>div{height:100%;width:0;background:var(--accent);transition:width .2s}
.result{display:flex;gap:16px;margin-top:16px;flex-wrap:wrap;align-items:flex-start}
.qr{text-align:center;margin:12px 0}
.qr svg{background:#fff;border-radius:10px;padding:6px;max-width:100%;height:auto}
table{width:100%;border-collapse:collapse;font-size:.92rem}
th,td{border-bottom:1px solid var(--border);padding:8px;text-align:left;vertical-align:top}
code{word-break:normal;overflow-wrap:anywhere}
details{border:1px solid var(--border);border-radius:10px;padding:10px 14px;margin:8px 0}
summary{cursor:pointer;font-weight:600}
footer{max-width:860px;margin:16px auto;text-align:center}
form label{margin-bottom:10px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media (max-width:560px){.grid2{grid-template-columns:1fr}}
`;

function pageShell(title, bodyHtml) {
  return '<!DOCTYPE html>\n<html lang="vi"><head><meta charset="utf-8">\n' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
    '<title>' + escapeHtml(title) + '</title>\n<style>' + UI_CSS + '</style></head>\n' +
    '<body>' + bodyHtml + '</body></html>';
}

function guidesHtml() {
  return `
<section class="card">
<h2>Hướng dẫn</h2>
<details><summary>Tin cậy chứng chỉ sau khi cài</summary>
<p>Nếu iPhone báo “Nhà phát triển doanh nghiệp chưa được tin cậy”: mở
<strong>Cài đặt → Cài đặt chung → VPN &amp; Quản lý thiết bị</strong>, chọn tên
chứng chỉ/doanh nghiệp của app, bấm <strong>Tin cậy</strong>, rồi mở lại app.
App ký bằng chứng chỉ cá nhân (AltStore/SideStore) cũng tin cậy ở mục này.</p></details>
<details><summary>Bật Chế độ nhà phát triển (iOS 16+)</summary>
<p>App sideload trên iOS 16 trở lên cần Chế độ nhà phát triển:
<strong>Cài đặt → Quyền riêng tư &amp; Bảo mật → Chế độ nhà phát triển</strong>,
bật lên và khởi động lại máy khi được hỏi. Nếu không thấy mục này, hãy cài thử
một app sideload trước rồi quay lại kiểm tra.</p></details>
<details><summary>Lấy UDID để đăng ký Ad Hoc</summary>
<p>Chứng chỉ Ad Hoc/Development chỉ cài được trên máy đã đăng ký UDID trong
provisioning profile. Dùng mục “Lấy UDID” ở trên: cài profile, máy tự gửi UDID
về, sao chép gửi cho người cấp chứng chỉ để họ thêm máy và cấp lại profile.</p></details>
<details><summary>IPA chưa ký: AltStore / SideStore / Feather / ESign</summary>
<p>IPA chưa ký <strong>không cài trực tiếp từ Safari được</strong> — đây là giới
hạn của iOS, không web nào bỏ qua được. Các cách thật: (1) ký lại bằng chứng chỉ
của bạn trên bản server VPS/Docker đi kèm repo này (thư mục <code>server/</code>,
dùng zsign); (2) dùng AltStore/SideStore ký bằng Apple ID của bạn (miễn phí,
app hết hạn sau 7 ngày, tối đa 3 app); (3) Feather/ESign với chứng chỉ bạn tự
cung cấp. Không gửi chứng chỉ .p12 hay mật khẩu lên web này — bản Workers không
nhận và không ký được.</p></details>
<details><summary>Lỗi thường gặp</summary>
<ul>
<li><strong>“Không thể cài đặt ứng dụng”</strong>: IPA chưa ký, chứng chỉ hết
hạn/bị thu hồi, UDID máy chưa đăng ký (Ad Hoc), hoặc Bundle ID không khớp
provisioning. Kiểm tra cảnh báo ở mục phân tích IPA.</li>
<li><strong>Bấm Cài đặt không có gì xảy ra</strong>: hãy mở link bằng Safari
trên iPhone (không phải trình duyệt trong Facebook/Zalo), và manifest + IPA phải
ở địa chỉ HTTPS công khai.</li>
<li><strong>Cài xong app văng khi mở</strong>: chứng chỉ bị thu hồi/hết hạn,
hoặc app cần iOS cao hơn máy. Cài lại bằng chứng chỉ còn hạn.</li>
<li><strong>“Nhà phát triển doanh nghiệp chưa được tin cậy”</strong>: xem mục
tin cậy chứng chỉ ở trên.</li>
</ul></details>
</section>`;
}

function homeHtml(config) {
  const r2 = !!config.r2Enabled;
  const configJson = JSON.stringify({
    mediafire: true,
    r2Enabled: r2,
    maxIpaBytes: config.maxIpaBytes,
    partSize: config.partSize,
  }).replace(/</g, '\\u003c');
  const mediafireSection = `
<p class="muted">Cách lưu mặc định, <strong>không cần R2</strong>: file IPA nằm
trong tài khoản MediaFire của chính bạn, web này chỉ tạo trang cài đặt ngắn
<code>/mf/&lt;mã-file&gt;</code> + mã QR và chuyển tiếp file khi iPhone tải.</p>
<ol>
<li>Tải file <code>.ipa</code> đã ký lên tài khoản MediaFire của bạn.</li>
<li>Đặt file ở chế độ <strong>công khai</strong> (public / anyone with the
link), không đặt mật khẩu cho file.</li>
<li>Sao chép link file (dạng
<code>https://www.mediafire.com/file/&lt;mã-file&gt;/ten-file.ipa/file</code>)
và dán vào ô dưới đây.</li>
</ol>
<label>Link file IPA trên MediaFire
<input type="url" id="mf-url" placeholder="https://www.mediafire.com/file/xxxxxxxxxxxx/app.ipa/file"></label>
<div class="row"><button class="btn primary" id="mf-create">Tạo trang cài đặt từ MediaFire</button></div>
<p class="error" id="mf-error"></p>
<div id="mf-result"></div>
<p class="muted small">Web không tải file lên MediaFire thay bạn được: việc đó
cần thông tin đăng nhập/API của tài khoản MediaFire đặt làm secret của Worker,
hiện không có và bạn không nên gửi mật khẩu qua chat. Link tải trực tiếp của
MediaFire có thể hết hạn theo thời gian; web lấy lại link mới mỗi lần iPhone
tải nên trang cài đặt vẫn dùng được chừng nào file còn công khai trên
MediaFire. Giới hạn dung lượng/băng thông phụ thuộc gói MediaFire của bạn.</p>`;
  const uploadSection = r2 ? `
<h3>Tùy chọn phụ: tải IPA lên kho R2 của web</h3>
<p class="muted">Kho R2 đang bật. Tải file .ipa lên đây để lấy trang cài đặt riêng
<code>/i/&lt;mã&gt;</code> kèm mã QR. Tối đa ${escapeHtml(formatBytes(config.maxIpaBytes))},
tải theo từng phần ${escapeHtml(formatBytes(config.partSize))}, hủy được giữa chừng.
Web không tự tải IPA từ link ngoài về kho R2 (tránh lạm dụng máy chủ).</p>
<div class="dropzone" id="up-drop">Kéo-thả file .ipa vào đây hoặc bấm để chọn
<input type="file" id="up-file" accept=".ipa" hidden></div>
<div class="grid2" style="margin-top:12px">
<label>Thời hạn link
<select id="up-expiry"><option value="24h">24 giờ</option>
<option value="7d" selected>7 ngày</option><option value="never">Vĩnh viễn</option></select></label>
<label>Mật khẩu link (không bắt buộc)
<input type="password" id="up-password" autocomplete="new-password"
placeholder="Để trống nếu không đặt"></label>
</div>
<div class="row"><button class="btn primary" id="up-start" disabled>Tải lên R2 và tạo link cài</button>
<button class="btn danger" id="up-cancel" hidden>Hủy tải lên</button></div>
<div class="progress" hidden id="up-progress-wrap"><div id="up-progress"></div></div>
<p class="muted small" id="up-status"></p>
<div id="up-result"></div>`
  : `
<p class="muted small">Kho R2 (tùy chọn phụ) chưa bật trên bản web này — không
cần thiết nữa vì đã có MediaFire ở trên. Chủ web muốn bật thêm thì tạo bucket
R2 và gắn binding trong cấu hình Worker (xem README trong repo).</p>`;
  const udidSection = r2 ? `
<p class="muted">Tạo profile lấy UDID: cài profile trên iPhone, máy tự gửi UDID
về web này và hiện tại đây. Token có hạn 1 giờ.</p>
<div class="row"><button class="btn primary" id="udid-start">Tạo profile lấy UDID</button></div>
<div id="udid-result"></div>`
  : `
<p class="muted">Chưa bật R2 thì web không tự nhận UDID được. Bạn có thể tạo
file profile trỏ về địa chỉ callback HTTPS của server riêng của bạn (bản
<code>server/</code> trong repo có sẵn đầu nhận UDID), hoặc bật R2 để web này
nhận trực tiếp.</p>
<label>Địa chỉ callback HTTPS của bạn
<input type="url" id="udid-callback" placeholder="https://server-cua-ban/udid/callback/TOKEN"></label>
<div class="row"><button class="btn primary" id="udid-download">Tải profile .mobileconfig</button></div>
<p class="error" id="udid-error"></p>`;

  return pageShell('Lẩu IPA — cài đặt app iOS từ file .ipa', `
<header class="topbar"><span class="logo">🍲 Lẩu IPA</span>
<span class="badge on">Lưu IPA: MediaFire${r2 ? ' + R2' : ''}</span></header>
<main>
<section class="card">
<h1 style="margin-top:0">Cài đặt app iOS từ file .ipa</h1>
<p>Phân tích file .ipa ngay trong trình duyệt, lưu IPA trên MediaFire để lấy
trang cài đặt ngắn + mã QR, hoặc tạo link cài đặt OTA
(<code>itms-services</code>) cho IPA đã ký và đã host HTTPS.</p>
<div class="warn"><strong>Giới hạn thật của iOS:</strong> chỉ IPA đã ký hợp lệ
(Enterprise, hoặc Ad Hoc/Development có đăng ký UDID của máy) mới cài qua web
được. IPA chưa ký phải ký lại bằng chứng chỉ của bạn trên bản server VPS đi kèm
repo (thư mục <code>server/</code>) hoặc dùng AltStore/SideStore. Bản Workers
này không chạy được zsign và không nhận chứng chỉ.</div>
</section>

<section class="card">
<h2>1. Phân tích file .ipa</h2>
<p class="muted">File chỉ đọc tại trình duyệt của bạn, không gửi lên máy chủ.
Đọc được Info.plist dạng XML và binary, provisioning profile và icon (kể cả icon
CgBI của iOS). File rất lớn vẫn đọc được vì chỉ đọc các mục cần thiết, nhưng
trình duyệt yếu có thể chậm.</p>
<div class="dropzone" id="an-drop">Kéo-thả file .ipa vào đây hoặc bấm để chọn
<input type="file" id="an-file" accept=".ipa" hidden></div>
<p class="error" id="an-error"></p>
<div id="an-result"></div>
</section>

<section class="card">
<h2>2. Tạo link cài cho IPA đã host HTTPS</h2>
<p class="muted">Dán link HTTPS trực tiếp tới file IPA đã ký (đã host công khai).
Web tạo manifest.plist tại địa chỉ của web này, link cài và mã QR. Thông tin app
được tự điền từ mục phân tích ở trên, bạn sửa tay được.</p>
<label>Link IPA (HTTPS) <input type="url" id="f-ipa" placeholder="https://example.com/app.ipa"></label>
<div class="grid2">
<label>Tên app <input type="text" id="f-name" placeholder="Tên ứng dụng"></label>
<label>Bundle ID <input type="text" id="f-bid" placeholder="com.example.app"></label>
<label>Phiên bản <input type="text" id="f-version" placeholder="1.0.0"></label>
<label>Link icon (HTTPS, không bắt buộc) <input type="url" id="f-icon" placeholder="https://example.com/icon.png"></label>
</div>
<div class="row"><button class="btn primary" id="f-create">Tạo link cài đặt</button></div>
<p class="error" id="f-error"></p>
<div id="f-result"></div>
</section>

<section class="card">
<h2>3. Lưu IPA trên MediaFire</h2>
${mediafireSection}
${uploadSection}
</section>

<section class="card">
<h2>4. Lấy UDID của máy</h2>
${udidSection}
</section>

${guidesHtml()}
</main>
<footer class="muted small">Lẩu IPA — bản Cloudflare Workers. Ký lại IPA bằng
chứng chỉ của bạn: dùng bản server VPS/Docker trong thư mục <code>server/</code>
của repo.</footer>
<script>window.__LAUIPA__ = ${configJson};</script>
<script src="/core.js"></script>
<script src="/app.js"></script>`);
}

function installPageHtml(record, opts) {
  const tokenQs = opts.token ? '?t=' + encodeURIComponent(opts.token) : '';
  const manifestUrl = opts.origin + '/i/' + record.id + '/manifest.plist' + tokenQs;
  const itms = buildItmsLink(manifestUrl);
  const pageUrl = opts.origin + '/i/' + record.id;
  const warnings = (record.warnings || []).map((w) =>
    '<li>' + escapeHtml(w) + '</li>').join('');
  const certExpiry = record.provision && record.provision.expiresAt
    ? record.provision.expiresAt.slice(0, 10) : 'không rõ';
  let qr = '';
  try { qr = '<div class="qr">' + qrSvg(pageUrl, 6) + '</div>'; } catch { qr = ''; }
  return pageShell('Cài đặt ' + record.name + ' — Lẩu IPA', `
<main><section class="card install-card">
${record.hasIcon
    ? '<img class="app-icon" src="/i/' + record.id + '/icon.png' + tokenQs + '" alt="Icon">'
    : '<div class="app-icon placeholder">IPA</div>'}
<h1>${escapeHtml(record.name)}</h1>
<p class="muted">Phiên bản ${escapeHtml(record.version)}${record.build ?
    ' (build ' + escapeHtml(record.build) + ')' : ''} · ${escapeHtml(formatBytes(record.size))}${record.minIos ?
    ' · iOS ' + escapeHtml(record.minIos) + '+' : ''}${record.architectures && record.architectures.length ?
    ' · ' + escapeHtml(record.architectures.join(', ')) : ''}</p>
<p class="muted small">Bundle ID: <code>${escapeHtml(record.bundleId)}</code><br>
Chứng chỉ/provisioning hết hạn: ${escapeHtml(certExpiry)}${record.provision ?
    ' · ' + escapeHtml(record.provision.type) : ''}</p>
${warnings ? '<div class="warn"><strong>Lưu ý:</strong><ul>' + warnings + '</ul></div>' : ''}
<p id="not-ios" class="warn" hidden>Bạn không mở trang này bằng Safari trên
iPhone/iPad. Hãy quét mã QR bằng iPhone, hoặc sao chép link rồi mở bằng Safari
trên iPhone.</p>
<a class="btn primary big" id="install-btn" href="${escapeHtml(itms)}">Cài đặt</a>
<p class="muted small">Sau khi bấm Cài đặt, quay về màn hình chính để xem tiến
trình. Nếu iPhone báo chưa tin cậy nhà phát triển: Cài đặt → Cài đặt chung →
VPN &amp; Quản lý thiết bị → chọn chứng chỉ → Tin cậy.</p>
${qr}
<div class="row"><input readonly value="${escapeHtml(pageUrl)}" id="page-url">
<button class="btn" id="copy-btn">Sao chép link</button></div>
<p class="muted small"><a href="/">← Về trang chủ Lẩu IPA</a></p>
</section></main>
<script>
var ua = navigator.userAgent;
var isIos = /iPhone|iPad|iPod/.test(ua) ||
  (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
if (!isIos) document.getElementById('not-ios').hidden = false;
document.getElementById('copy-btn').addEventListener('click', function () {
  var v = document.getElementById('page-url').value;
  if (navigator.clipboard) navigator.clipboard.writeText(v);
  this.textContent = 'Đã sao chép';
});
</script>`);
}

/** Trang cài đặt dùng chung cho link rút gọn /s/<token> và MediaFire /mf/<mã>. */
function genericInstallPageHtml(opts) {
  const itms = buildItmsLink(opts.manifestUrl);
  const warnings = (opts.warnings || []).map((w) =>
    '<li>' + escapeHtml(w) + '</li>').join('');
  let qr = '';
  try { qr = '<div class="qr">' + qrSvg(opts.pageUrl, 6) + '</div>'; } catch { qr = ''; }
  const meta = [
    opts.version ? 'Phiên bản ' + escapeHtml(opts.version) +
      (opts.build ? ' (build ' + escapeHtml(opts.build) + ')' : '') : '',
    opts.size ? escapeHtml(formatBytes(opts.size)) : '',
    opts.minIos ? 'iOS ' + escapeHtml(opts.minIos) + '+' : '',
    opts.architectures && opts.architectures.length
      ? escapeHtml(opts.architectures.join(', ')) : '',
  ].filter(Boolean).join(' · ');
  return pageShell('Cài đặt ' + opts.name + ' — Lẩu IPA', `
<main><section class="card install-card">
${opts.iconUrl
    ? '<img class="app-icon" src="' + escapeHtml(opts.iconUrl) + '" alt="Icon">'
    : '<div class="app-icon placeholder">IPA</div>'}
<h1>${escapeHtml(opts.name)}</h1>
${meta ? '<p class="muted">' + meta + '</p>' : ''}
<p class="muted small">Bundle ID: <code>${escapeHtml(opts.bundleId)}</code>${opts.certExpiry ?
    '<br>Chứng chỉ/provisioning hết hạn: ' + escapeHtml(opts.certExpiry) : ''}${opts.provisionType ?
    ' · ' + escapeHtml(opts.provisionType) : ''}</p>
${opts.noticeHtml || ''}
${warnings ? '<div class="warn"><strong>Lưu ý:</strong><ul>' + warnings + '</ul></div>' : ''}
<p id="not-ios" class="warn" hidden>Bạn không mở trang này bằng Safari trên
iPhone/iPad. Hãy quét mã QR bằng iPhone, hoặc sao chép link rồi mở bằng Safari
trên iPhone.</p>
<a class="btn primary big" id="install-btn" href="${escapeHtml(itms)}">Cài đặt</a>
<p class="muted small">Sau khi bấm Cài đặt, quay về màn hình chính để xem tiến
trình. Nếu iPhone báo chưa tin cậy nhà phát triển: Cài đặt → Cài đặt chung →
VPN &amp; Quản lý thiết bị → chọn chứng chỉ → Tin cậy.</p>
${qr}
<div class="row"><input readonly value="${escapeHtml(opts.pageUrl)}" id="page-url">
<button class="btn" id="copy-btn">Sao chép link</button></div>
${opts.extraHtml || ''}
<p class="muted small"><a href="/">← Về trang chủ Lẩu IPA</a></p>
</section></main>
<script>
var ua = navigator.userAgent;
var isIos = /iPhone|iPad|iPod/.test(ua) ||
  (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
if (!isIos) document.getElementById('not-ios').hidden = false;
document.getElementById('copy-btn').addEventListener('click', function () {
  var v = document.getElementById('page-url').value;
  if (navigator.clipboard) navigator.clipboard.writeText(v);
  this.textContent = 'Đã sao chép';
});
</script>`);
}

/** Trang MediaFire khi không phân tích tự động được: nhập tay thông tin app. */
function mediaFireFallbackHtml(opts) {
  const fb = opts.fallback || {};
  return pageShell('Cài đặt từ MediaFire — Lẩu IPA', `
<main><section class="card install-card">
<div class="app-icon placeholder">IPA</div>
<h1>Cài đặt từ MediaFire</h1>
<div class="warn"><strong>Chưa phân tích tự động được file IPA này.</strong>
${escapeHtml(opts.analysisError || '')}
Hãy điền tên app, Bundle ID và phiên bản (xem ở mục phân tích IPA tại trang chủ)
để tạo nút cài đặt. File vẫn được tải qua web này từ MediaFire khi iPhone cài.</div>
<form method="GET" action="/mf/${escapeHtml(opts.quickkey)}" style="text-align:left">
<label>Tên app <input type="text" name="name" required maxlength="200"
value="${escapeHtml(fb.name || '')}" placeholder="Tên ứng dụng"></label>
<label>Bundle ID <input type="text" name="bid" required
value="${escapeHtml(fb.bid || '')}" placeholder="com.example.app"></label>
<label>Phiên bản <input type="text" name="version" required
value="${escapeHtml(fb.version || '')}" placeholder="1.0.0"></label>
<button class="btn primary" type="submit">Tạo nút cài đặt</button>
</form>
<p class="muted small">File gốc: <a href="${escapeHtml(opts.mediafireUrl)}"
rel="noopener noreferrer">mở trên MediaFire</a> ·
<a href="/">← Về trang chủ Lẩu IPA</a></p>
</section></main>`);
}

function passwordPageHtml(record, error) {
  return pageShell('Link có mật khẩu — Lẩu IPA', `
<main><section class="card install-card">
<h1>${escapeHtml(record.name)}</h1>
<p>Link cài đặt này được bảo vệ bằng mật khẩu.</p>
${error ? '<p class="error">' + escapeHtml(error) + '</p>' : ''}
<form method="POST" action="/i/${record.id}/unlock">
<label>Mật khẩu <input type="password" name="password" required
autocomplete="current-password"></label>
<button class="btn primary" type="submit">Mở link cài đặt</button>
</form>
<p class="muted small"><a href="/">← Về trang chủ Lẩu IPA</a></p>
</section></main>`);
}

function udidDoneHtml(entry) {
  const udid = entry && entry.udid ? entry.udid : null;
  return pageShell('UDID của máy — Lẩu IPA', `
<main><section class="card install-card">
<h1>UDID của máy</h1>
${udid
    ? '<p><code id="udid">' + escapeHtml(udid) + '</code></p>' +
      '<button class="btn primary" id="copy-udid">Sao chép UDID</button>' +
      '<p class="muted">Gửi UDID này cho người cấp chứng chỉ để đăng ký máy ' +
      'vào provisioning Ad Hoc.</p>' +
      '<script>document.getElementById("copy-udid").addEventListener("click",' +
      'function(){if(navigator.clipboard)navigator.clipboard.writeText(' +
      'document.getElementById("udid").textContent);this.textContent="Đã sao chép";});</script>'
    : '<p>Chưa nhận được UDID. Hãy cài profile rồi quay lại trang này.</p>'}
<p><a href="/">← Về trang chủ</a></p>
</section></main>`);
}

function adminHtml() {
  return pageShell('Quản trị — Lẩu IPA', `
<header class="topbar"><span class="logo">🍲 Lẩu IPA — Quản trị</span>
<a class="btn" href="/">Trang chủ</a></header>
<main><section class="card">
<p class="muted">Nhập token quản trị (secret <code>ADMIN_TOKEN</code> của Worker).
Token chỉ giữ trong phiên trình duyệt này, không gửi đi nơi khác ngoài web này.
Chưa đặt secret thì quản trị bị tắt và máy chủ sẽ báo rõ.</p>
<div class="row"><input type="password" id="admin-token" placeholder="ADMIN_TOKEN"
autocomplete="current-password" style="flex:1">
<button class="btn primary" id="admin-load">Xem danh sách</button></div>
<p class="error" id="admin-error"></p>
<p class="muted" id="admin-storage"></p>
<div id="admin-list"></div>
</section></main>
<script>
(function () {
  var tokenInput = document.getElementById('admin-token');
  tokenInput.value = sessionStorage.getItem('lauipa-admin') || '';
  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function headers() { return { Authorization: 'Bearer ' + tokenInput.value }; }
  function load() {
    sessionStorage.setItem('lauipa-admin', tokenInput.value);
    document.getElementById('admin-error').textContent = '';
    fetch('/api/admin/apps', { headers: headers() })
      .then(function (r) { return r.json().then(function (b) { return { ok: r.ok, body: b }; }); })
      .then(function (res) {
        if (!res.ok) throw new Error(res.body.error || 'Lỗi máy chủ');
        var apps = res.body.apps || [];
        document.getElementById('admin-storage').textContent =
          apps.length + ' app đang lưu trong kho R2.';
        if (!apps.length) {
          document.getElementById('admin-list').innerHTML =
            '<p class="muted">Chưa có app nào.</p>';
          return;
        }
        document.getElementById('admin-list').innerHTML =
          '<table><tr><th>App</th><th>Dung lượng</th><th>Hết hạn link</th><th></th></tr>' +
          apps.map(function (a) {
            return '<tr><td><a href="/i/' + a.id + '">' + esc(a.name) + '</a> ' +
              esc(a.version) + '<br><span class="muted small">' + esc(a.bundleId) +
              (a.hasPassword ? ' · có mật khẩu' : '') + '</span></td>' +
              '<td>' + esc(a.sizeHuman || a.size) + '</td>' +
              '<td>' + (a.expiresAt ? new Date(a.expiresAt).toLocaleString('vi-VN') : 'vĩnh viễn') + '</td>' +
              '<td><button class="btn danger" data-del="' + a.id + '">Xóa</button></td></tr>';
          }).join('') + '</table>';
        Array.prototype.forEach.call(
          document.querySelectorAll('[data-del]'), function (btn) {
            btn.addEventListener('click', function () {
              if (!window.confirm('Xóa app này và file IPA khỏi kho?')) return;
              fetch('/api/admin/apps/' + btn.getAttribute('data-del'),
                { method: 'DELETE', headers: headers() })
                .then(function () { load(); });
            });
          });
      })
      .catch(function (err) {
        document.getElementById('admin-error').textContent = err.message;
      });
  }
  document.getElementById('admin-load').addEventListener('click', load);
  if (tokenInput.value) load();
})();
</script>`);
}

/* ===== src/index.js ===== */
/* Lẩu IPA — bản Cloudflare Workers.
   Lưu IPA mặc định trên MediaFire (người dùng tự tải lên tài khoản của họ,
   dán link file công khai; Worker tạo trang cài /mf/<mã>, proxy file và QR,
   không cần R2 và không giữ thông tin đăng nhập MediaFire). Ngoài ra:
   phân tích IPA trong trình duyệt, manifest stateless + link rút gọn /s/
   cho IPA đã host HTTPS, UDID profile; có binding IPA_BUCKET (R2) thì thêm
   tải IPA lên kho, trang cài riêng, UDID callback, quản trị.
   Workers không chạy được zsign/binary nên không ký lại tại đây; ký lại dùng
   bản server VPS/Docker trong thư mục server/ của repo. */







const ID_RE = /^[A-Za-z0-9_-]{6,32}$/;
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline'; " +
    "style-src 'unsafe-inline'; img-src 'self' data: blob:; " +
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; " +
    "form-action 'self'",
};

function config(env) {
  const maxIpaBytes = parseInt(env.MAX_IPA_BYTES || '', 10) || 2 * 1024 * 1024 * 1024;
  let partSize = parseInt(env.UPLOAD_PART_BYTES || '', 10) || 8 * 1024 * 1024;
  // R2 multipart yêu cầu mỗi phần (trừ phần cuối) tối thiểu 5 MiB và bằng nhau;
  // mặc định 8 MiB. Chỉ hạ thấp khi test với mock R2.
  partSize = Math.max(16 * 1024, Math.min(partSize, 64 * 1024 * 1024));
  return {
    maxIpaBytes,
    partSize,
    rateLimitPerHour: parseInt(env.RATE_LIMIT_UPLOADS_PER_HOUR || '', 10) || 20,
    publicBaseUrl: (env.PUBLIC_BASE_URL || '').replace(/\/+$/, ''),
  };
}
function originOf(request, env) {
  const cfg = config(env);
  if (cfg.publicBaseUrl.startsWith('https://')) return cfg.publicBaseUrl;
  return new URL(request.url).origin;
}
function respond(body, status, headers) {
  return new Response(body, {
    status: status || 200,
    headers: { ...SECURITY_HEADERS, ...(headers || {}) },
  });
}
function jsonResponse(obj, status) {
  return respond(JSON.stringify(obj), status || 200, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
}
function errorJson(status, message) {
  return jsonResponse({ error: message }, status);
}
function htmlResponse(html, status, extraHeaders) {
  return respond(html, status || 200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    ...(extraHeaders || {}),
  });
}
async function readJsonBody(request, maxBytes) {
  const buf = await request.arrayBuffer();
  if (buf.byteLength > (maxBytes || 1024 * 1024)) {
    throw Object.assign(new Error('Dữ liệu gửi lên quá lớn'), { status: 413 });
  }
  if (!buf.byteLength) return {};
  try {
    return JSON.parse(new TextDecoder('utf-8').decode(buf));
  } catch {
    throw Object.assign(new Error('JSON không hợp lệ'), { status: 400 });
  }
}
function clientIp(request) {
  return request.headers.get('cf-connecting-ip') ||
    (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() ||
    'unknown';
}
/* Giới hạn tốc độ best-effort trong bộ nhớ của từng isolate: Workers có thể
   chạy nhiều isolate nên đây không phải giới hạn cứng toàn cục. */
const uploadHits = new Map();
function rateLimited(ip, limitPerHour) {
  const now = Date.now();
  const hits = (uploadHits.get(ip) || []).filter((t) => now - t < 3600000);
  if (hits.length >= limitPerHour) { uploadHits.set(ip, hits); return true; }
  hits.push(now);
  uploadHits.set(ip, hits);
  if (uploadHits.size > 10000) uploadHits.clear();
  return false;
}

/* ---------- Mật khẩu link + token ngắn hạn ---------- */
async function hashPassword(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const iterations = 100000;
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, key, 256);
  return 'pbkdf2$' + iterations + '$' + bytesToHex(salt) + '$' +
    bytesToHex(new Uint8Array(bits));
}
async function verifyPassword(password, stored) {
  if (!stored || !password) return false;
  const parts = String(stored).split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = parseInt(parts[1], 10);
  if (!iterations || iterations > 1000000) return false;
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(parts[2]), iterations, hash: 'SHA-256' },
    key, 256);
  return timingSafeEqualStr(bytesToHex(new Uint8Array(bits)), parts[3]);
}
async function sessionSecret(env) {
  if (env.SESSION_SECRET) return env.SESSION_SECRET;
  const key = 'meta/session-secret.txt';
  const existing = await env.IPA_BUCKET.get(key);
  if (existing) return (await existing.text()).trim();
  const secret = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  await env.IPA_BUCKET.put(key, secret);
  return secret;
}
async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign(
    'HMAC', key, new TextEncoder().encode(data));
  return bytesToHex(new Uint8Array(sig));
}
async function makeAccessToken(env, appId, ttlSeconds) {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  return exp + '.' + (await hmacHex(await sessionSecret(env), appId + '.' + exp));
}
async function verifyAccessToken(env, appId, token) {
  if (!token || typeof token !== 'string') return false;
  const dot = token.indexOf('.');
  if (dot === -1) return false;
  const exp = parseInt(token.slice(0, dot), 10);
  const sig = token.slice(dot + 1);
  if (!exp || exp < Date.now() / 1000 || !sig) return false;
  const expected = await hmacHex(await sessionSecret(env), appId + '.' + exp);
  return timingSafeEqualStr(sig, expected);
}

/* ---------- R2 helpers ---------- */
const ipaKey = (id) => 'ipa/' + id + '.ipa';
const iconKey = (id) => 'icon/' + id + '.png';
const metaKey = (id) => 'meta/' + id + '.json';
const pendingKey = (id) => 'pending/' + id + '.json';
const udidKey = (token) => 'udid/' + token + '.json';

async function r2GetJson(bucket, key) {
  const obj = await bucket.get(key);
  if (!obj) return null;
  try { return JSON.parse(await obj.text()); } catch { return null; }
}
async function r2PutJson(bucket, key, value) {
  await bucket.put(key, JSON.stringify(value), {
    httpMetadata: { contentType: 'application/json' },
  });
}
async function deleteAppObjects(bucket, id) {
  await bucket.delete([ipaKey(id), iconKey(id), metaKey(id), pendingKey(id)]);
}
function publicApp(record, origin) {
  const { passwordHash, ...rest } = record;
  return {
    ...rest,
    hasPassword: !!passwordHash,
    sizeHuman: formatBytes(record.size),
    installUrl: origin + '/i/' + record.id,
  };
}
function expiryFromChoice(choice) {
  if (choice === '24h') return Date.now() + 24 * 3600000;
  if (choice === '7d') return Date.now() + 7 * 24 * 3600000;
  if (choice === 'never') return null;
  return undefined; // lựa chọn không hợp lệ
}
const R2_DISABLED_MSG =
  'Kho R2 (tùy chọn phụ) chưa được bật trên bản web này. Hãy lưu IPA trên ' +
  'MediaFire ở mục 3 của trang chủ — cách đó không cần R2. Chủ web muốn bật ' +
  'thêm R2 thì tạo bucket và gắn binding trong cấu hình Worker (xem README).';

/* ---------- Manifest stateless + QR + UDID profile (không cần R2) ---------- */
function validateHttpsUrl(value, label) {
  if (!value || typeof value !== 'string' || value.length > 2048) {
    return label + ' không hợp lệ (tối đa 2048 ký tự)';
  }
  if (/[\s<>"']/.test(value)) return label + ' chứa ký tự không hợp lệ';
  let url;
  try { url = new URL(value); } catch { return label + ' không phải địa chỉ hợp lệ'; }
  if (url.protocol !== 'https:') return label + ' phải là địa chỉ HTTPS';
  if (!url.hostname) return label + ' thiếu tên miền';
  if (url.username || url.password) return label + ' không được chứa tài khoản/mật khẩu';
  return null;
}
function validateAppFields(bid, name, version) {
  if (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$/.test(bid || '') ||
      String(bid).includes('..')) {
    return 'Bundle ID (bid) không hợp lệ';
  }
  if (!name || name.length > 200 || /[\u0000-\u001f\u007f]/.test(name)) {
    return 'Tên app (name) không hợp lệ (1–200 ký tự)';
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(version || '')) {
    return 'Phiên bản (version) không hợp lệ';
  }
  return null;
}
function validateInstallParams(params) {
  let err = validateHttpsUrl(params.ipa, 'Link IPA');
  if (!err && params.icon) err = validateHttpsUrl(params.icon, 'Link icon');
  if (!err) err = validateAppFields(params.bid, params.name, params.version);
  return err;
}
function manifestResponse(params) {
  return respond(buildManifestPlist({
    ipaUrl: params.ipa, iconUrl: params.icon || null,
    bundleId: params.bid, version: params.version, name: params.name,
  }), 200, {
    'Content-Type': 'text/x-plist; charset=utf-8',
    'Cache-Control': 'no-store',
  });
}
function statelessManifest(url) {
  const params = {
    ipa: url.searchParams.get('ipa') || '',
    bid: url.searchParams.get('bid') || '',
    name: url.searchParams.get('name') || '',
    version: url.searchParams.get('version') || '',
    icon: url.searchParams.get('icon') || '',
  };
  const err = validateInstallParams(params);
  if (err) return errorJson(400, err);
  return manifestResponse(params);
}

/* Link cài rút gọn /s/<token> cho mã QR: token chứa tham số manifest đã nén
   + checksum (xem lib/util.js). QR mã hóa URL ngắn này thay vì link
   itms-services dài vượt sức chứa QR. */
async function handleShortLinkCreate(request, env) {
  const body = await readJsonBody(request, 16384);
  const params = {
    ipa: typeof body.ipa === 'string' ? body.ipa.trim() : '',
    bid: typeof body.bid === 'string' ? body.bid.trim() : '',
    name: typeof body.name === 'string' ? body.name.trim() : '',
    version: typeof body.version === 'string' ? body.version.trim() : '',
    icon: typeof body.icon === 'string' ? body.icon.trim() : '',
  };
  const err = validateInstallParams(params);
  if (err) return errorJson(400, err);
  const token = await encodeInstallToken(params);
  const origin = originOf(request, env);
  const shortUrl = origin + '/s/' + token;
  return jsonResponse({
    token, shortUrl,
    manifestUrl: shortUrl + '/manifest.plist',
    itmsLink: buildItmsLink(shortUrl + '/manifest.plist'),
  }, 201);
}
async function handleShortLinkRoutes(request, env, parts) {
  const origin = originOf(request, env);
  let params;
  try {
    params = await decodeInstallToken(parts[1] || '');
  } catch (err) {
    return htmlResponse(pageShell('Link cài không hợp lệ — Lẩu IPA',
      '<main><section class="card"><h1>Link cài không hợp lệ</h1><p>' +
      escapeHtml(err.message) +
      '</p><p><a href="/">Về trang chủ</a></p></section></main>'), 400);
  }
  const err = validateInstallParams(params);
  if (err) return errorJson(400, err);
  if (request.method === 'GET' && parts.length === 2) {
    const shortUrl = origin + '/s/' + parts[1];
    return htmlResponse(genericInstallPageHtml({
      name: params.name, bundleId: params.bid, version: params.version,
      iconUrl: params.icon || null,
      manifestUrl: shortUrl + '/manifest.plist',
      pageUrl: shortUrl,
    }));
  }
  if ((request.method === 'GET' || request.method === 'HEAD') &&
      parts[2] === 'manifest.plist') {
    const res = manifestResponse(params);
    return request.method === 'HEAD'
      ? respond(null, 200, Object.fromEntries(res.headers)) : res;
  }
  return errorJson(404, 'Không tìm thấy trang');
}

/* ---------- Lưu IPA trên MediaFire (mặc định, không cần R2) ---------- */
function mediaFirePublicApp(analysis) {
  if (!analysis) return null;
  const { icon, ...rest } = analysis;
  return { ...rest, hasIcon: !!icon, sizeHuman: formatBytes(analysis.size) };
}
async function handleMediaFireResolve(request, env) {
  const cfg = config(env);
  if (rateLimited(clientIp(request), cfg.rateLimitPerHour * 3)) {
    return errorJson(429, 'Bạn kiểm tra link MediaFire quá nhiều lần, hãy thử lại sau');
  }
  const body = await readJsonBody(request, 16384);
  let parsed;
  try {
    parsed = parseMediaFireUrl(typeof body.url === 'string' ? body.url : '');
  } catch (err) {
    return errorJson(err.status || 400, err.message);
  }
  const origin = originOf(request, env);
  let analysis = null;
  let analysisError = null;
  try {
    analysis = await analyzeMediaFireIpa(parsed.quickkey);
  } catch (err) {
    analysisError = err.message;
    // Phân biệt lỗi link/file (xóa, riêng tư, captcha) với lỗi phân tích:
    // lỗi link thì báo thẳng để người dùng sửa, không tạo trang cài hỏng.
    if (err.status === 400 || err.status === 403 || err.status === 404) {
      return errorJson(err.status, err.message);
    }
  }
  return jsonResponse({
    quickkey: parsed.quickkey,
    mediafireUrl: parsed.fileUrl,
    installUrl: origin + '/mf/' + parsed.quickkey,
    app: mediaFirePublicApp(analysis),
    analysisError,
  }, 201);
}
async function handleMediaFireRoutes(request, env, parts, url) {
  const origin = originOf(request, env);
  const quickkey = parts[1] || '';
  if (!MEDIAFIRE_QUICKKEY_RE.test(quickkey)) {
    return errorJson(400, 'Mã file (quickkey) MediaFire không hợp lệ');
  }
  const pageUrl = origin + '/mf/' + quickkey;
  const mediafireUrl = 'https://www.mediafire.com/file/' + quickkey + '/file';

  if ((request.method === 'GET' || request.method === 'HEAD') &&
      parts[2] === 'file.ipa') {
    let resolved;
    try {
      resolved = await resolveMediaFireDirect(quickkey);
    } catch (err) {
      return errorJson(err.status || 502, err.message);
    }
    const headers = { 'User-Agent': MEDIAFIRE_UA };
    const range = request.headers.get('range');
    if (range && request.method === 'GET') headers.Range = range;
    let upstream;
    try {
      upstream = await fetchMediaFireDirect(resolved.directUrl, {
        method: request.method, headers,
      });
    } catch (err) {
      return errorJson(err.status || 502, err.message);
    }
    if (upstream.status !== 200 && upstream.status !== 206) {
      if (upstream.body) await upstream.body.cancel().catch(() => {});
      if (upstream.status === 416) {
        return respond(null, 416, {
          'Content-Range': upstream.headers.get('content-range') || 'bytes */*',
        });
      }
      return errorJson(502,
        'MediaFire từ chối tải file (HTTP ' + upstream.status + '). ' +
        'File có thể đã bị xóa, để riêng tư hoặc link tải đã hết hạn — ' +
        'hãy thử lại sau ít phút.');
    }
    const fileName = (resolved.fileName || (quickkey + '.ipa'))
      .replace(/[^A-Za-z0-9._-]+/g, '_');
    const outHeaders = {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': 'attachment; filename="' +
        (fileName.toLowerCase().endsWith('.ipa') ? fileName : fileName + '.ipa') + '"',
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'private, no-store',
    };
    for (const h of ['content-length', 'content-range']) {
      const v = upstream.headers.get(h);
      if (v) outHeaders[h] = v;
    }
    return respond(request.method === 'HEAD' ? null : upstream.body,
      upstream.status, outHeaders);
  }

  // Phân tích (có cache trong isolate); lỗi phân tích -> phương án nhập tay.
  let analysis = null;
  let analysisError = null;
  try {
    analysis = await analyzeMediaFireIpa(quickkey);
  } catch (err) {
    analysisError = err;
  }
  const fallback = {
    bid: url.searchParams.get('bid') || '',
    name: url.searchParams.get('name') || '',
    version: url.searchParams.get('version') || '',
  };
  const fallbackValid = !validateAppFields(
    fallback.bid, fallback.name, fallback.version);
  const app = analysis
    ? {
        name: analysis.name, bundleId: analysis.bundleId,
        version: analysis.version, build: analysis.build,
        size: analysis.size, minIos: analysis.minIos,
        architectures: analysis.architectures,
        warnings: analysis.warnings,
        certExpiry: analysis.provision && analysis.provision.expiresAt
          ? analysis.provision.expiresAt.slice(0, 10) : null,
        provisionType: analysis.provision ? analysis.provision.type : null,
        iconUrl: analysis.icon ? pageUrl + '/icon.png' : null,
      }
    : (fallbackValid
        ? { ...fallback, bundleId: fallback.bid, warnings: [], iconUrl: null }
        : null);

  if (request.method === 'GET' && parts.length === 2) {
    if (!app && analysisError &&
        (analysisError.status === 403 || analysisError.status === 404)) {
      return htmlResponse(pageShell('Không tải được file MediaFire — Lẩu IPA',
        '<main><section class="card"><h1>Không tải được file MediaFire</h1><p>' +
        escapeHtml(analysisError.message) +
        '</p><p>File gốc: <a href="' + escapeHtml(mediafireUrl) +
        '" rel="noopener noreferrer">mở trên MediaFire</a> · ' +
        '<a href="/">Về trang chủ</a></p></section></main>'),
        analysisError.status);
    }
    if (!app) {
      return htmlResponse(mediaFireFallbackHtml({
        quickkey, mediafireUrl, fallback,
        analysisError: analysisError ? analysisError.message : '',
      }));
    }
    const notice = analysis ? '' :
      '<div class="warn"><strong>Thông tin app do người tạo link nhập tay</strong> ' +
      'vì web chưa phân tích tự động được file trên MediaFire' +
      (analysisError ? ' (' + escapeHtml(analysisError.message) + ')' : '') +
      '. Hãy chắc chắn Bundle ID/phiên bản đúng với file IPA.</div>';
    const qs = analysis ? '' : '?' + new URLSearchParams(fallback).toString();
    return htmlResponse(genericInstallPageHtml({
      ...app,
      manifestUrl: pageUrl + '/manifest.plist' + qs,
      pageUrl: pageUrl + qs,
      noticeHtml: notice,
      extraHtml: '<p class="muted small">File IPA lưu trên MediaFire: ' +
        '<a href="' + escapeHtml(mediafireUrl) + '" rel="noopener noreferrer">' +
        'mở file gốc trên MediaFire</a></p>',
    }));
  }
  if ((request.method === 'GET' || request.method === 'HEAD') &&
      parts[2] === 'manifest.plist') {
    if (!app) {
      return errorJson(400,
        'Chưa có thông tin app để tạo manifest: web không phân tích tự động ' +
        'được file MediaFire này và link thiếu bid/name/version hợp lệ. ' +
        'Hãy mở trang cài đặt để điền thông tin.');
    }
    const res = manifestResponse({
      ipa: pageUrl + '/file.ipa',
      icon: app.iconUrl || '',
      bid: app.bundleId, version: app.version, name: app.name,
    });
    return request.method === 'HEAD'
      ? respond(null, 200, Object.fromEntries(res.headers)) : res;
  }
  if (request.method === 'GET' && parts[2] === 'icon.png') {
    if (!analysis || !analysis.icon) return errorJson(404, 'App không có icon');
    return respond(analysis.icon, 200, {
      'Content-Type': 'image/png',
      'Cache-Control': 'public, max-age=3600',
    });
  }
  return errorJson(404, 'Không tìm thấy trang');
}

function qrEndpoint(url) {
  const text = url.searchParams.get('text') || '';
  if (new TextEncoder().encode(text).length > 213) {
    return errorJson(400, 'Nội dung QR quá dài (tối đa 213 byte ở mức M)');
  }
  if (!text.startsWith('itms-services://') && !text.startsWith('https://')) {
    return errorJson(400, 'QR chỉ tạo cho link itms-services hoặc HTTPS');
  }
  try {
    return respond(qrSvg(text, 6), 200, {
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    });
  } catch (err) {
    return errorJson(400, err.message);
  }
}
function udidProfileStateless(url) {
  const callback = url.searchParams.get('callback') || '';
  const err = validateHttpsUrl(callback, 'Địa chỉ callback');
  if (err) return errorJson(400, err);
  const body = buildMobileconfig(
    callback, crypto.randomUUID(), 'lauipa.udid.' + randomId(8));
  return respond(body, 200, {
    'Content-Type': 'application/x-apple-aspen-config; charset=utf-8',
    'Content-Disposition': 'attachment; filename="lau-ipa-udid.mobileconfig"',
    'Cache-Control': 'no-store',
  });
}

/* ---------- Tải IPA lên R2 (multipart) ---------- */
async function handleUploadRoutes(request, env, parts) {
  const bucket = env.IPA_BUCKET;
  const cfg = config(env);
  const origin = originOf(request, env);

  // POST /api/uploads — tạo phiên tải
  if (request.method === 'POST' && parts.length === 2) {
    if (rateLimited(clientIp(request), cfg.rateLimitPerHour)) {
      return errorJson(429, 'Bạn tải lên quá nhiều lần trong 1 giờ, hãy thử lại sau');
    }
    const body = await readJsonBody(request, 16384);
    const size = body.size;
    if (!Number.isInteger(size) || size < 1) {
      return errorJson(400, 'Dung lượng file không hợp lệ');
    }
    if (size > cfg.maxIpaBytes) {
      return errorJson(413, 'File vượt giới hạn ' + formatBytes(cfg.maxIpaBytes));
    }
    const fileName = typeof body.fileName === 'string'
      ? body.fileName.slice(0, 255) : 'app.ipa';
    const expiresAt = expiryFromChoice(body.expiry || '7d');
    if (expiresAt === undefined) {
      return errorJson(400, 'Thời hạn link chỉ nhận 24h, 7d hoặc never');
    }
    let passwordHash = null;
    if (body.password != null && body.password !== '') {
      if (typeof body.password !== 'string' || body.password.length > 200) {
        return errorJson(400, 'Mật khẩu link tối đa 200 ký tự');
      }
      passwordHash = await hashPassword(body.password);
    }
    const id = randomId(12);
    const upload = await bucket.createMultipartUpload(ipaKey(id), {
      httpMetadata: { contentType: 'application/octet-stream' },
    });
    const partCount = Math.ceil(size / cfg.partSize);
    await r2PutJson(bucket, pendingKey(id), {
      id, uploadId: upload.uploadId, fileName, size,
      partSize: cfg.partSize, partCount, expiresAt, passwordHash,
      createdAt: Date.now(),
    });
    return jsonResponse(
      { id, partSize: cfg.partSize, partCount, maxIpaBytes: cfg.maxIpaBytes }, 201);
  }

  const id = parts[2];
  if (!id || !ID_RE.test(id)) return errorJson(404, 'Không tìm thấy phiên tải lên');
  const pending = await r2GetJson(bucket, pendingKey(id));

  // GET /api/uploads/:id — trạng thái phiên (phần đã gửi do trình duyệt theo dõi;
  // R2 binding không có API liệt kê part nên máy chủ không tự biết phần nào đã tới)
  if (request.method === 'GET' && parts.length === 3) {
    if (!pending) return errorJson(404, 'Phiên tải lên không tồn tại hoặc đã hoàn tất');
    return jsonResponse({
      id, size: pending.size, partSize: pending.partSize,
      partCount: pending.partCount, createdAt: pending.createdAt,
    });
  }

  // PUT /api/uploads/:id/parts/:n
  if (request.method === 'PUT' && parts[3] === 'parts' && parts[4]) {
    if (!pending) return errorJson(404, 'Phiên tải lên không tồn tại hoặc đã hoàn tất');
    const partNumber = parseInt(parts[4], 10);
    if (!Number.isInteger(partNumber) || partNumber < 1 ||
        partNumber > pending.partCount) {
      return errorJson(400, 'Số thứ tự phần không hợp lệ');
    }
    const expected = partNumber < pending.partCount
      ? pending.partSize
      : pending.size - pending.partSize * (pending.partCount - 1);
    const bytes = await request.arrayBuffer();
    if (bytes.byteLength !== expected) {
      return errorJson(400, 'Phần ' + partNumber + ' phải đúng ' + expected +
        ' byte, nhận được ' + bytes.byteLength + ' byte');
    }
    const upload = bucket.resumeMultipartUpload(ipaKey(id), pending.uploadId);
    const part = await upload.uploadPart(partNumber, bytes);
    return jsonResponse({ partNumber: part.partNumber, etag: part.etag });
  }

  // POST /api/uploads/:id/abort
  if (request.method === 'POST' && parts[3] === 'abort') {
    if (pending) {
      try {
        await bucket.resumeMultipartUpload(ipaKey(id), pending.uploadId).abort();
      } catch { /* phiên có thể đã bị hủy/hết hạn phía R2 */ }
      await bucket.delete(pendingKey(id));
    }
    return jsonResponse({ ok: true });
  }

  // POST /api/uploads/:id/complete
  if (request.method === 'POST' && parts[3] === 'complete') {
    if (!pending) return errorJson(404, 'Phiên tải lên không tồn tại hoặc đã hoàn tất');
    const body = await readJsonBody(request, 256 * 1024);
    const partsList = body.parts;
    if (!Array.isArray(partsList) || partsList.length !== pending.partCount) {
      return errorJson(400, 'Danh sách phần chưa đủ: cần ' + pending.partCount + ' phần');
    }
    const seen = new Set();
    for (const part of partsList) {
      if (!part || !Number.isInteger(part.partNumber) ||
          part.partNumber < 1 || part.partNumber > pending.partCount ||
          typeof part.etag !== 'string' || !part.etag || part.etag.length > 256 ||
          seen.has(part.partNumber)) {
        return errorJson(400, 'Danh sách phần không hợp lệ');
      }
      seen.add(part.partNumber);
    }
    const sorted = [...partsList].sort((a, b) => a.partNumber - b.partNumber);
    const upload = bucket.resumeMultipartUpload(ipaKey(id), pending.uploadId);
    await upload.complete(sorted);
    const head = await bucket.head(ipaKey(id));
    if (!head || head.size !== pending.size) {
      await deleteAppObjects(bucket, id);
      return errorJson(422, 'File ghép xong lệch dung lượng, đã xóa. Hãy tải lại.');
    }
    // Phân tích bằng range read: chỉ đọc central directory + vài mục nhỏ.
    const reader = async (offset, length) => {
      const obj = await bucket.get(ipaKey(id), { range: { offset, length } });
      if (!obj) throw new Error('Không đọc được file IPA trong kho');
      return new Uint8Array(await obj.arrayBuffer());
    };
    let analysis;
    try {
      analysis = await analyzeIpa(reader, pending.size);
    } catch (err) {
      await deleteAppObjects(bucket, id);
      return errorJson(422, err.message);
    }
    if (analysis.icon) {
      await bucket.put(iconKey(id), analysis.icon, {
        httpMetadata: { contentType: 'image/png' },
      });
    }
    const record = {
      id,
      name: analysis.name,
      bundleId: analysis.bundleId,
      version: analysis.version,
      build: analysis.build,
      minIos: analysis.minIos,
      architectures: analysis.architectures,
      size: pending.size,
      originalName: pending.fileName,
      hasIcon: !!analysis.icon,
      provision: analysis.provision,
      provisionError: analysis.provisionError,
      warnings: analysis.warnings,
      createdAt: Date.now(),
      expiresAt: pending.expiresAt,
      passwordHash: pending.passwordHash,
    };
    await r2PutJson(bucket, metaKey(id), record);
    await bucket.delete(pendingKey(id));
    return jsonResponse({ app: publicApp(record, origin) }, 201);
  }

  return errorJson(404, 'Không tìm thấy API tải lên');
}

/* ---------- Trang cài đặt /i/:id ---------- */
async function loadRecordOrRespond(env, id) {
  const record = ID_RE.test(id) ? await r2GetJson(env.IPA_BUCKET, metaKey(id)) : null;
  if (!record) {
    return { response: htmlResponse(pageShell('Không tìm thấy app — Lẩu IPA',
      '<main><section class="card"><h1>Không tìm thấy app</h1>' +
      '<p>Link không tồn tại hoặc đã bị xóa. <a href="/">Về trang chủ</a></p>' +
      '</section></main>'), 404) };
  }
  if (record.expiresAt && Date.now() > record.expiresAt) {
    // Hết hạn kiểm tra lười khi truy cập (không dùng cron): xóa luôn file.
    await deleteAppObjects(env.IPA_BUCKET, id);
    return { response: htmlResponse(pageShell('Link đã hết hạn — Lẩu IPA',
      '<main><section class="card"><h1>Link đã hết hạn</h1>' +
      '<p>File IPA đã bị xóa khỏi kho. <a href="/">Về trang chủ</a></p>' +
      '</section></main>'), 410) };
  }
  return { record };
}
async function hasAccess(request, env, record, url) {
  if (!record.passwordHash) return true;
  if (await verifyAccessToken(env, record.id, url.searchParams.get('t'))) return true;
  const cookie = request.headers.get('cookie') || '';
  const match = cookie.match(new RegExp('lauipa_' + record.id + '=([^;]+)'));
  return match
    ? verifyAccessToken(env, record.id, decodeURIComponent(match[1]))
    : false;
}
async function handleInstallRoutes(request, env, parts, url) {
  const bucket = env.IPA_BUCKET;
  const origin = originOf(request, env);
  const id = parts[1];
  const { record, response } = await loadRecordOrRespond(env, id);
  if (response) return response;

  if (request.method === 'POST' && parts[2] === 'unlock') {
    const form = await request.formData().catch(() => null);
    const password = form ? String(form.get('password') || '') : '';
    if (!record.passwordHash ||
        !(await verifyPassword(password, record.passwordHash))) {
      return htmlResponse(
        passwordPageHtml(record, 'Mật khẩu không đúng, hãy thử lại.'), 401);
    }
    const token = await makeAccessToken(env, id, 3600);
    return respond(null, 303, {
      Location: '/i/' + id,
      'Set-Cookie': 'lauipa_' + id + '=' + encodeURIComponent(token) +
        '; Path=/i/' + id + '; Max-Age=3600; HttpOnly; SameSite=Lax; Secure',
    });
  }

  const access = await hasAccess(request, env, record, url);
  if ((request.method === 'GET' || request.method === 'HEAD') && parts.length === 2) {
    if (!access) return htmlResponse(passwordPageHtml(record), 401);
    // Token ngắn hạn nhúng vào manifest/IPA URL vì tiến trình cài đặt của
    // iOS không gửi cookie của Safari khi tải manifest và IPA.
    const token = record.passwordHash
      ? await makeAccessToken(env, id, 3600) : null;
    return htmlResponse(installPageHtml(record, { origin, token }));
  }
  if (!access) {
    return errorJson(401,
      'Link có mật khẩu — hãy mở trang cài đặt và nhập mật khẩu trước');
  }
  const token = record.passwordHash ? url.searchParams.get('t') : null;
  const tokenQs = token ? '?t=' + encodeURIComponent(token) : '';

  if ((request.method === 'GET' || request.method === 'HEAD') &&
      parts[2] === 'manifest.plist') {
    const body = buildManifestPlist({
      ipaUrl: origin + '/i/' + id + '/app.ipa' + tokenQs,
      iconUrl: record.hasIcon ? origin + '/i/' + id + '/icon.png' + tokenQs : null,
      bundleId: record.bundleId, version: record.version, name: record.name,
    });
    return respond(request.method === 'HEAD' ? null : body, 200, {
      'Content-Type': 'text/x-plist; charset=utf-8',
      'Cache-Control': 'no-store',
    });
  }
  if (request.method === 'GET' && parts[2] === 'qr.svg') {
    try {
      return respond(qrSvg(origin + '/i/' + id, 6), 200, {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'Cache-Control': 'public, max-age=3600',
      });
    } catch (err) {
      return errorJson(400, err.message);
    }
  }
  if (request.method === 'GET' && parts[2] === 'icon.png') {
    const obj = await bucket.get(iconKey(id));
    if (!obj) return errorJson(404, 'App không có icon');
    return respond(obj.body, 200, {
      'Content-Type': 'image/png',
      'Cache-Control': 'private, max-age=3600',
    });
  }
  if ((request.method === 'GET' || request.method === 'HEAD') &&
      parts[2] === 'app.ipa') {
    const head = await bucket.head(ipaKey(id));
    if (!head) return errorJson(404, 'File IPA không còn trong kho');
    const size = head.size;
    const headers = {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': 'attachment; filename="' + id + '.ipa"',
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'private, no-store',
    };
    const range = request.headers.get('range');
    if (range && request.method === 'GET') {
      const match = /^bytes=(\d*)-(\d*)$/.exec(range.trim());
      if (!match || (match[1] === '' && match[2] === '')) {
        return respond(null, 416, { 'Content-Range': 'bytes */' + size });
      }
      let start, end;
      if (match[1] === '') {
        const suffix = parseInt(match[2], 10);
        if (!suffix) return respond(null, 416, { 'Content-Range': 'bytes */' + size });
        start = Math.max(0, size - suffix);
        end = size - 1;
      } else {
        start = parseInt(match[1], 10);
        end = match[2] === '' ? size - 1
          : Math.min(parseInt(match[2], 10), size - 1);
      }
      if (start > end || start >= size) {
        return respond(null, 416, { 'Content-Range': 'bytes */' + size });
      }
      const obj = await bucket.get(ipaKey(id), {
        range: { offset: start, length: end - start + 1 },
      });
      if (!obj) return errorJson(404, 'File IPA không còn trong kho');
      return respond(obj.body, 206, {
        ...headers,
        'Content-Range': 'bytes ' + start + '-' + end + '/' + size,
        'Content-Length': String(end - start + 1),
      });
    }
    if (request.method === 'HEAD') {
      return respond(null, 200, { ...headers, 'Content-Length': String(size) });
    }
    const obj = await bucket.get(ipaKey(id));
    if (!obj) return errorJson(404, 'File IPA không còn trong kho');
    return respond(obj.body, 200, {
      ...headers, 'Content-Length': String(size),
    });
  }
  return errorJson(404, 'Không tìm thấy trang');
}

/* ---------- UDID qua R2 ---------- */
async function handleUdidRoutes(request, env, parts) {
  const bucket = env.IPA_BUCKET;
  const origin = originOf(request, env);
  if (request.method === 'POST' && parts[0] === 'api' && parts.length === 3) {
    const token = randomId(24);
    await r2PutJson(bucket, udidKey(token), {
      udid: null, createdAt: Date.now(), expiresAt: Date.now() + 3600000,
    });
    return jsonResponse(
      { token, profileUrl: origin + '/udid/' + token + '.mobileconfig' }, 201);
  }
  if (request.method === 'GET' && parts[0] === 'api' && parts[2]) {
    const entry = await r2GetJson(bucket, udidKey(parts[2]));
    if (!entry || entry.expiresAt < Date.now()) {
      return errorJson(404, 'Token UDID không tồn tại hoặc đã hết hạn');
    }
    return jsonResponse(entry);
  }
  if (request.method === 'GET' && parts[1] && parts[1].endsWith('.mobileconfig')) {
    const token = parts[1].slice(0, -'.mobileconfig'.length);
    const entry = ID_RE.test(token) ? await r2GetJson(bucket, udidKey(token)) : null;
    if (!entry || entry.expiresAt < Date.now()) {
      return errorJson(404, 'Token UDID không tồn tại hoặc đã hết hạn, hãy tạo lại');
    }
    const body = buildMobileconfig(
      origin + '/udid/callback/' + token, crypto.randomUUID(),
      'lauipa.udid.' + token);
    return respond(body, 200, {
      'Content-Type': 'application/x-apple-aspen-config; charset=utf-8',
      'Content-Disposition': 'attachment; filename="lau-ipa-udid.mobileconfig"',
      'Cache-Control': 'no-store',
    });
  }
  if (request.method === 'POST' && parts[1] === 'callback' && parts[2]) {
    const token = parts[2];
    const entry = ID_RE.test(token) ? await r2GetJson(bucket, udidKey(token)) : null;
    if (!entry || entry.expiresAt < Date.now()) {
      return errorJson(404, 'Token UDID không tồn tại hoặc đã hết hạn');
    }
    const buf = await request.arrayBuffer();
    if (buf.byteLength > 1024 * 1024) return errorJson(413, 'Dữ liệu UDID quá lớn');
    let parsed;
    try {
      parsed = parseEmbeddedPlist(new Uint8Array(buf));
    } catch {
      return errorJson(400, 'Không đọc được dữ liệu UDID máy gửi về');
    }
    if (!parsed.UDID) return errorJson(400, 'Dữ liệu máy gửi về không chứa UDID');
    await r2PutJson(bucket, udidKey(token), {
      ...entry,
      udid: String(parsed.UDID),
      product: parsed.PRODUCT ? String(parsed.PRODUCT) : null,
      version: parsed.VERSION ? String(parsed.VERSION) : null,
      serial: parsed.SERIAL ? String(parsed.SERIAL) : null,
      receivedAt: Date.now(),
    });
    return respond(null, 301, { Location: origin + '/udid/done/' + token });
  }
  if (request.method === 'GET' && parts[1] === 'done' && parts[2]) {
    const entry = ID_RE.test(parts[2])
      ? await r2GetJson(bucket, udidKey(parts[2])) : null;
    return htmlResponse(udidDoneHtml(entry));
  }
  return errorJson(404, 'Không tìm thấy trang UDID');
}

/* ---------- Quản trị ---------- */
function isAdmin(request, env) {
  if (!env.ADMIN_TOKEN) return false;
  const header = request.headers.get('authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  return !!token && timingSafeEqualStr(token, env.ADMIN_TOKEN);
}
async function handleAdminRoutes(request, env, parts) {
  if (!env.ADMIN_TOKEN) {
    return errorJson(503,
      'Trang quản trị đang tắt: hãy đặt secret ADMIN_TOKEN cho Worker ' +
      '(wrangler secret put ADMIN_TOKEN)');
  }
  if (!isAdmin(request, env)) return errorJson(401, 'Token quản trị không đúng');
  const bucket = env.IPA_BUCKET;
  const origin = originOf(request, env);
  if (request.method === 'GET' && parts[2] === 'apps') {
    const records = [];
    let cursor;
    do {
      const listed = await bucket.list({ prefix: 'meta/', cursor, limit: 200 });
      for (const obj of listed.objects) {
        if (obj.key === 'meta/session-secret.txt') continue;
        const record = await r2GetJson(bucket, obj.key);
        if (record && record.id) records.push(record);
        if (records.length >= 1000) break;
      }
      cursor = listed.truncated ? listed.cursor : undefined;
    } while (cursor && records.length < 1000);
    records.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    return jsonResponse({ apps: records.map((r) => publicApp(r, origin)) });
  }
  if (request.method === 'DELETE' && parts[2] === 'apps' && parts[3]) {
    if (!ID_RE.test(parts[3])) return errorJson(404, 'Không tìm thấy app');
    const record = await r2GetJson(bucket, metaKey(parts[3]));
    if (!record) return errorJson(404, 'Không tìm thấy app');
    await deleteAppObjects(bucket, parts[3]);
    return jsonResponse({ ok: true });
  }
  if (request.method === 'GET' && parts[2] === 'storage') {
    let appCount = 0, totalBytes = 0, cursor;
    do {
      const listed = await bucket.list({ prefix: 'meta/', cursor, limit: 200 });
      for (const obj of listed.objects) {
        if (obj.key === 'meta/session-secret.txt') continue;
        const record = await r2GetJson(bucket, obj.key);
        if (record && record.id) { appCount++; totalBytes += record.size || 0; }
      }
      cursor = listed.truncated ? listed.cursor : undefined;
    } while (cursor);
    return jsonResponse({
      appCount, totalBytes, totalHuman: formatBytes(totalBytes),
    });
  }
  return errorJson(404, 'Không tìm thấy API quản trị');
}

/* ---------- Định tuyến ---------- */
async function handleFetch(request, env) {
  env = env || {};
  try {
    const url = new URL(request.url);
    const parts = url.pathname.split('/').filter(Boolean)
      .map((p) => { try { return decodeURIComponent(p); } catch { return p; } });
    const cfg = config(env);
    const r2Enabled = !!env.IPA_BUCKET;

    if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      return htmlResponse(homeHtml({
        r2Enabled, maxIpaBytes: cfg.maxIpaBytes, partSize: cfg.partSize,
      }));
    }
    if (request.method === 'GET' && url.pathname === '/core.js') {
      return respond(coreJsSource(), 200, {
        'Content-Type': 'text/javascript; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
      });
    }
    if (request.method === 'GET' && url.pathname === '/app.js') {
      return respond(appJsSource(), 200, {
        'Content-Type': 'text/javascript; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
      });
    }
    if (request.method === 'GET' && url.pathname === '/healthz') {
      return jsonResponse({ ok: true, r2Enabled, version: '1.1.0' });
    }
    if (request.method === 'GET' && url.pathname === '/api/config') {
      return jsonResponse({
        mediafire: true,
        r2Enabled,
        maxIpaBytes: cfg.maxIpaBytes,
        maxIpaHuman: formatBytes(cfg.maxIpaBytes),
        partSize: cfg.partSize,
        signing: false,
        signingNote: 'Workers không chạy được zsign; ký lại dùng bản server ' +
          'VPS/Docker trong thư mục server/ của repo.',
      });
    }
    if (request.method === 'GET' && url.pathname === '/manifest.plist') {
      return statelessManifest(url);
    }
    if (request.method === 'GET' && url.pathname === '/qr.svg') {
      return qrEndpoint(url);
    }
    if (request.method === 'GET' && url.pathname === '/udid.mobileconfig') {
      return udidProfileStateless(url);
    }
    if (request.method === 'GET' && url.pathname === '/admin') {
      return htmlResponse(adminHtml());
    }
    if (request.method === 'POST' && url.pathname === '/api/short-link') {
      return await handleShortLinkCreate(request, env);
    }
    if (parts[0] === 's' && parts[1]) {
      return await handleShortLinkRoutes(request, env, parts);
    }
    if (request.method === 'POST' && url.pathname === '/api/mediafire/resolve') {
      return await handleMediaFireResolve(request, env);
    }
    if (parts[0] === 'mf' && parts[1]) {
      return await handleMediaFireRoutes(request, env, parts, url);
    }

    const needsR2 =
      (parts[0] === 'api' && parts[1] === 'uploads') ||
      (parts[0] === 'api' && parts[1] === 'udid') ||
      parts[0] === 'udid' ||
      (parts[0] === 'api' && parts[1] === 'admin') ||
      (parts[0] === 'i' && parts[1]);
    if (needsR2 && !r2Enabled) {
      if (parts[0] === 'i') {
        return htmlResponse(pageShell('Chưa bật kho lưu file — Lẩu IPA',
          '<main><section class="card"><h1>Kho R2 chưa bật</h1><p>' +
          escapeHtml(R2_DISABLED_MSG) +
          '</p><p><a href="/">Về trang chủ</a></p></section></main>'), 503);
      }
      return errorJson(503, R2_DISABLED_MSG);
    }
    if (parts[0] === 'api' && parts[1] === 'uploads') {
      return await handleUploadRoutes(request, env, parts);
    }
    if (parts[0] === 'api' && parts[1] === 'udid') {
      return await handleUdidRoutes(request, env, parts);
    }
    if (parts[0] === 'udid') return await handleUdidRoutes(request, env, parts);
    if (parts[0] === 'api' && parts[1] === 'admin') {
      return await handleAdminRoutes(request, env, parts);
    }
    if (parts[0] === 'i' && parts[1]) {
      return await handleInstallRoutes(request, env, parts, url);
    }
    return errorJson(404, 'Không tìm thấy trang');
  } catch (err) {
    console.error('[Lẩu IPA] Lỗi:', err && err.stack || err);
    return errorJson(err.status || 500, err.message || 'Lỗi máy chủ');
  }
}

export default { fetch: handleFetch };
