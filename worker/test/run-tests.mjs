/* Test Lẩu IPA bản Workers — chạy: npm test (Node thuần, không wrangler).
   Gọi thẳng handler của Worker với mock R2 trong bộ nhớ (put/get/head/
   delete/list + multipart create/uploadPart/complete/abort + range read),
   kiểm tra: manifest stateless + chống lạm dụng/XSS, QR giải mã độc lập,
   lõi phân tích phía trình duyệt (/core.js) trên IPA giả lập, luồng R2
   tải phần -> phân tích -> trang cài -> manifest -> Range -> mật khẩu ->
   hết hạn -> UDID -> quản trị, và hành vi khi chưa có binding R2.
   Đây là test với mock, KHÔNG phải bucket R2 thật hay iPhone thật. */
import vm from 'node:vm';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import worker from '../src/index.js';
import { parsePlist } from '../src/lib/plist.js';
import { encodeMatrix } from '../src/lib/qr.js';
import { crc32Bytes } from '../src/lib/png.js';
import distWorker from '../dist/worker.js';

let passed = 0, failed = 0;
const failures = [];
function check(name, condition, extra) {
  if (condition) { passed++; console.log('  ✓ ' + name); }
  else {
    failed++; failures.push(name);
    console.log('  ✗ ' + name + (extra ? ' — ' + extra : ''));
  }
}

/* ---------- Mock R2 ---------- */
class MockR2 {
  constructor() { this.objects = new Map(); this.uploads = new Map(); }
  async put(key, value) {
    let bytes;
    if (typeof value === 'string') bytes = new TextEncoder().encode(value);
    else if (value instanceof Uint8Array) bytes = value.slice();
    else if (value instanceof ArrayBuffer) bytes = new Uint8Array(value.slice(0));
    else bytes = new Uint8Array(await new Response(value).arrayBuffer());
    this.objects.set(key, bytes);
    return { key, size: bytes.length };
  }
  async get(key, options) {
    const full = this.objects.get(key);
    if (!full) return null;
    let bytes = full;
    if (options && options.range) {
      const { offset, length } = options.range;
      bytes = full.subarray(offset, offset + length);
    }
    const snapshot = bytes.slice();
    return {
      key, size: full.length, body: snapshot,
      text: async () => new TextDecoder('utf-8').decode(snapshot),
      arrayBuffer: async () => snapshot.buffer.slice(
        snapshot.byteOffset, snapshot.byteOffset + snapshot.byteLength),
    };
  }
  async head(key) {
    const full = this.objects.get(key);
    return full ? { key, size: full.length } : null;
  }
  async delete(keyOrKeys) {
    for (const key of Array.isArray(keyOrKeys) ? keyOrKeys : [keyOrKeys]) {
      this.objects.delete(key);
    }
  }
  async list(options) {
    const prefix = (options && options.prefix) || '';
    const limit = (options && options.limit) || 1000;
    const start = options && options.cursor ? parseInt(options.cursor, 10) : 0;
    const keys = [...this.objects.keys()].filter((k) => k.startsWith(prefix)).sort();
    const slice = keys.slice(start, start + limit);
    const truncated = start + limit < keys.length;
    return {
      objects: slice.map((key) => ({
        key, size: this.objects.get(key).length, uploaded: new Date(),
      })),
      truncated,
      cursor: truncated ? String(start + limit) : undefined,
    };
  }
  async createMultipartUpload(key) {
    const uploadId = 'mock-upload-' + Math.random().toString(36).slice(2);
    this.uploads.set(uploadId, { key, parts: new Map() });
    return { key, uploadId, ...this.multipartOps(key, uploadId) };
  }
  resumeMultipartUpload(key, uploadId) {
    return { key, uploadId, ...this.multipartOps(key, uploadId) };
  }
  multipartOps(key, uploadId) {
    const self = this;
    return {
      async uploadPart(partNumber, value) {
        const upload = self.uploads.get(uploadId);
        if (!upload) throw new Error('multipart upload không tồn tại');
        const bytes = value instanceof ArrayBuffer
          ? new Uint8Array(value) : new Uint8Array(await new Response(value).arrayBuffer());
        upload.parts.set(partNumber, bytes.slice());
        return { partNumber, etag: '"etag-' + partNumber + '"' };
      },
      async complete(parts) {
        const upload = self.uploads.get(uploadId);
        if (!upload) throw new Error('multipart upload không tồn tại');
        const sorted = [...parts].sort((a, b) => a.partNumber - b.partNumber);
        const chunks = sorted.map((p) => {
          const bytes = upload.parts.get(p.partNumber);
          if (!bytes) throw new Error('thiếu part ' + p.partNumber);
          if (p.etag !== '"etag-' + p.partNumber + '"') throw new Error('etag lệch');
          return bytes;
        });
        const total = chunks.reduce((s, c) => s + c.length, 0);
        const out = new Uint8Array(total);
        let pos = 0;
        for (const c of chunks) { out.set(c, pos); pos += c.length; }
        self.objects.set(key, out);
        self.uploads.delete(uploadId);
        return { key, size: total };
      },
      async abort() { self.uploads.delete(uploadId); },
    };
  }
}

/* ---------- Fixture IPA giả lập đúng cấu trúc ---------- */
function makeZip(entries) {
  const locals = [], centrals = [];
  let offset = 0;
  for (const { name, data, deflate } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const stored = deflate ? zlib.deflateRawSync(data) : data;
    const method = deflate ? 8 : 0;
    const crc = crc32Bytes(new Uint8Array(data));
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x800, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(stored.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, stored);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(stored.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + stored.length;
  }
  const cdSize = centrals.reduce((s, b) => s + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, eocd]);
}
const ICON_PNG = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489' +
  '0000000a49444154789c63f8cfc0f01f00050001ff89993d1d0000000049454e44ae426082', 'hex');
function machOArm64() {
  const buf = Buffer.alloc(64);
  buf.writeUInt32LE(0xfeedfacf, 0);       // MH_MAGIC_64 (little-endian)
  buf.writeUInt32LE(0x0100000c, 4);       // CPU_TYPE_ARM64
  buf.writeUInt32LE(0, 8);                // subtype
  return buf;
}
function infoPlistXml({ name = 'App Kiểm Tra', bundleId = 'com.example.kiemtra', version = '1.2.3' } = {}) {
  return Buffer.from(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleDisplayName</key><string>${name}</string>
<key>CFBundleIdentifier</key><string>${bundleId}</string>
<key>CFBundleShortVersionString</key><string>${version}</string>
<key>CFBundleVersion</key><string>42</string>
<key>CFBundleExecutable</key><string>KiemTra</string>
<key>MinimumOSVersion</key><string>15.0</string>
<key>CFBundleIcons</key><dict><key>CFBundlePrimaryIcon</key><dict>
<key>CFBundleIconFiles</key><array><string>AppIcon60x60</string></array>
</dict></dict>
</dict></plist>`, 'utf8');
}
function provisionBlob({ bundlePattern = 'com.example.kiemtra', expires = '2099-01-01T00:00:00Z', allDevices = true } = {}) {
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Name</key><string>Profile Kiểm Tra</string>
<key>TeamName</key><string>Team Kiểm Tra</string>
<key>TeamIdentifier</key><array><string>ABCDE12345</string></array>
<key>CreationDate</key><date>2026-01-01T00:00:00Z</date>
<key>ExpirationDate</key><date>${expires}</date>
${allDevices ? '<key>ProvisionsAllDevices</key><true/>' :
    '<key>ProvisionedDevices</key><array><string>00008110-001A2B3C</string><string>00008110-004D5E6F</string></array>'}
<key>Entitlements</key><dict>
<key>application-identifier</key><string>ABCDE12345.${bundlePattern}</string>
<key>get-task-allow</key><false/>
</dict>
</dict></plist>`;
  return Buffer.concat([
    Buffer.alloc(64, 7), Buffer.from(xml, 'utf8'), Buffer.alloc(64, 9),
  ]);
}
function makeIpa(options = {}) {
  return makeZip([
    { name: 'Payload/KiemTra.app/Info.plist', data: options.infoPlist || infoPlistXml(options), deflate: true },
    { name: 'Payload/KiemTra.app/embedded.mobileprovision', data: options.provision || provisionBlob(options) },
    { name: 'Payload/KiemTra.app/AppIcon60x60@2x.png', data: ICON_PNG },
    { name: 'Payload/KiemTra.app/KiemTra', data: machOArm64(), deflate: true },
    { name: 'Payload/KiemTra.app/Assets.car', data: Buffer.alloc(options.padBytes || 0, 3) },
  ]);
}
// ---------- Giải mã QR độc lập (hồi quy: EC codewords từng bị ngược thứ tự) ----------
// Tự giải mã ma trận QR từ đầu: format bits -> bỏ mask -> đọc zigzag ->
// deinterleave -> kiểm tra syndrome Reed-Solomon từng block phải bằng 0 ->
// đọc lại payload byte-mode. Không dùng lại code của lib/qr.js (bảng EC dưới
// đây chép từ chuẩn ISO/IEC 18004, mức M) nên lỗi ở encoder sẽ lộ ra.
const QR_EC_TABLE_M = {
  1: [26, 10, [[1, 16]]], 2: [44, 16, [[1, 28]]], 3: [70, 26, [[1, 44]]],
  4: [100, 18, [[2, 32]]], 5: [134, 24, [[2, 43]]], 6: [172, 16, [[4, 27]]],
  7: [196, 18, [[4, 31]]], 8: [242, 22, [[2, 38], [2, 39]]],
  9: [292, 22, [[3, 36], [2, 37]]], 10: [346, 26, [[4, 43], [1, 44]]],
};
const QR_ALIGNMENT = {
  1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
  6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
};
const QR_GF_EXP = new Array(512), QR_GF_LOG = new Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    QR_GF_EXP[i] = x; QR_GF_LOG[x] = i;
    x <<= 1; if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) QR_GF_EXP[i] = QR_GF_EXP[i - 255];
}
const qrGfMul = (a, b) => (a === 0 || b === 0 ? 0 : QR_GF_EXP[QR_GF_LOG[a] + QR_GF_LOG[b]]);


function decodeQrMatrix(modules) {
  const errors = [];
  const size = modules.length;
  const version = (size - 17) / 4;
  if (!Number.isInteger(version) || version < 1 || version > 10) {
    return { version: 0, payload: '', errors: ['kích thước ma trận lạ: ' + size] };
  }
  // Format bits (cả 2 bản) + BCH + mức EC + mask
  let fmt = 0, fmt2 = 0;
  for (let i = 0; i <= 5; i++) if (modules[i][8]) fmt |= (1 << i);
  if (modules[7][8]) fmt |= (1 << 6);
  if (modules[8][8]) fmt |= (1 << 7);
  if (modules[8][7]) fmt |= (1 << 8);
  for (let i = 9; i < 15; i++) if (modules[8][14 - i]) fmt |= (1 << i);
  for (let i = 0; i < 8; i++) if (modules[8][size - 1 - i]) fmt2 |= (1 << i);
  for (let i = 8; i < 15; i++) if (modules[size - 15 + i][8]) fmt2 |= (1 << i);
  if (fmt !== fmt2) errors.push('2 bản format bits khác nhau');
  const fmtData = (fmt ^ 0x5412) >> 10;
  if ((fmtData >> 3) !== 0) errors.push('chỉ số mức EC không phải M (00)');
  const mask = fmtData & 7;
  {
    let d = fmt ^ 0x5412;
    for (let i = 14; i >= 10; i--) if ((d >> i) & 1) d ^= 0x537 << (i - 10);
    if (d !== 0) errors.push('BCH của format bits khác 0');
  }
  if (modules[size - 8][8] !== 1) errors.push('dark module không bật');
  // Version bits (version >= 7): 2 bản khớp nhau, đúng version, BCH bằng 0
  if (version >= 7) {
    let a = 0, b = 0;
    for (let i = 0; i < 18; i++) {
      if (modules[Math.floor(i / 3)][size - 11 + (i % 3)]) a |= (1 << i);
      if (modules[size - 11 + (i % 3)][Math.floor(i / 3)]) b |= (1 << i);
    }
    if (a !== b) errors.push('2 bản version bits khác nhau');
    if ((a >> 12) !== version) errors.push('version bits mã hóa version ' + (a >> 12));
    let d = a;
    for (let i = 17; i >= 12; i--) if ((d >> i) & 1) d ^= 0x1f25 << (i - 12);
    if (d !== 0) errors.push('BCH của version bits khác 0');
  }
  // Bản đồ ô chức năng (finder/format/timing/alignment/version) để bỏ qua khi đọc data
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const mark = (x, y) => { if (x >= 0 && x < size && y >= 0 && y < size) fn[y][x] = true; };
  for (let y = 0; y <= 8; y++) for (let x = 0; x <= 8; x++) mark(x, y);
  for (let y = 0; y <= 8; y++) for (let x = size - 8; x < size; x++) mark(x, y);
  for (let y = size - 8; y < size; y++) for (let x = 0; x <= 8; x++) mark(x, y);
  for (let i = 0; i < size; i++) { mark(i, 6); mark(6, i); }
  for (const cy of QR_ALIGNMENT[version]) for (const cx of QR_ALIGNMENT[version]) {
    const nearFinder = (cx <= 8 && cy <= 8) || (cx >= size - 9 && cy <= 8) ||
      (cx <= 8 && cy >= size - 9);
    if (nearFinder) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) mark(cx + dx, cy + dy);
  }
  if (version >= 7) {
    for (let i = 0; i < 6; i++) for (let j = 0; j < 3; j++) {
      mark(size - 11 + j, i); mark(i, size - 11 + j);
    }
  }
  // Đọc zigzag từ góc dưới-phải + bỏ mask theo đúng công thức chuẩn
  const maskFn = [
    (x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, (x, y) => x % 3 === 0,
    (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0,
    (x, y) => ((x * y) % 2 + (x * y) % 3) === 0,
    (x, y) => (((x * y) % 2 + (x * y) % 3) % 2) === 0,
    (x, y) => (((x + y) % 2 + (x * y) % 3) % 2) === 0,
  ][mask];
  const bits = [];
  let upward = true;
  for (let x = size - 1; x > 0; x -= 2) {
    if (x === 6) x = 5; // bỏ cột timing
    for (let step = 0; step < size; step++) {
      const y = upward ? size - 1 - step : step;
      for (const xx of [x, x - 1]) {
        if (!fn[y][xx]) bits.push(modules[y][xx] ^ (maskFn(xx, y) ? 1 : 0));
      }
    }
    upward = !upward;
  }
  const [total, ecPerBlock, groups] = QR_EC_TABLE_M[version];
  const codewords = [];
  for (let i = 0; i < total; i++) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | (bits[i * 8 + j] || 0);
    codewords.push(v);
  }
  if (bits.slice(total * 8).some((b) => b !== 0)) errors.push('remainder bits khác 0');
  // Deinterleave thành các block data + EC
  const blockSpecs = [];
  for (const [count, per] of groups) for (let i = 0; i < count; i++) blockSpecs.push(per);
  const blocks = blockSpecs.map((per) => ({ data: new Array(per), ec: new Array(ecPerBlock) }));
  let idx = 0;
  const maxData = Math.max(...blockSpecs);
  for (let i = 0; i < maxData; i++) {
    for (let b = 0; b < blocks.length; b++) {
      if (i < blockSpecs[b]) blocks[b].data[i] = codewords[idx++];
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (let b = 0; b < blocks.length; b++) blocks[b].ec[i] = codewords[idx++];
  }
  if (idx !== total) errors.push('số codeword lệch: ' + idx + '/' + total);
  // Syndrome Reed-Solomon từng block: đa thức data+EC tại alpha^0..alpha^(ec-1)
  // phải bằng 0 hết. Đây là kiểm tra bắt được lỗi EC ngược thứ tự ngày trước.
  for (const block of blocks) {
    const poly = [...block.data, ...block.ec];
    for (let i = 0; i < ecPerBlock; i++) {
      let acc = 0;
      for (const coef of poly) acc = qrGfMul(acc, QR_GF_EXP[i]) ^ coef;
      if (acc !== 0) { errors.push('syndrome Reed-Solomon khác 0'); break; }
    }
  }
  // Đọc lại payload byte-mode từ các block data ghép theo thứ tự
  const dataBits = [];
  for (const block of blocks) {
    for (const cw of block.data) for (let i = 7; i >= 0; i--) dataBits.push((cw >> i) & 1);
  }
  let pos = 0;
  const read = (n) => { let v = 0; for (let i = 0; i < n; i++) v = (v << 1) | dataBits[pos++]; return v; };
  if (read(4) !== 0b0100) errors.push('mode không phải byte mode');
  const len = read(version >= 10 ? 16 : 8);
  const payloadBytes = [];
  for (let i = 0; i < len; i++) payloadBytes.push(read(8));
  return { version, payload: Buffer.from(payloadBytes).toString('utf8'), errors };
}


const ORIGIN = 'https://lau-ipa.khahdihdz.workers.dev';
function call(env, path, init) {
  return worker.fetch(new Request(ORIGIN + path, init), env);
}
async function uploadIpa(env, buffer, extra = {}) {
  const createdRes = await call(env, '/api/uploads', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fileName: 'KiemTra.ipa', size: buffer.length, expiry: '7d', ...extra,
    }),
  });
  const created = await createdRes.json();
  if (!createdRes.ok) return { createdRes, created, parts: [] };
  const parts = [];
  // Gửi phần theo thứ tự ngược để chứng minh ghép đúng thứ tự
  for (let i = created.partCount - 1; i >= 0; i--) {
    const chunk = buffer.subarray(
      i * created.partSize, Math.min(buffer.length, (i + 1) * created.partSize));
    const res = await call(env, '/api/uploads/' + created.id + '/parts/' + (i + 1),
      { method: 'PUT', body: chunk });
    const body = await res.json();
    if (!res.ok) throw new Error('part ' + (i + 1) + ' lỗi: ' + JSON.stringify(body));
    parts.push(body);
  }
  const completeRes = await call(env, '/api/uploads/' + created.id + '/complete', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ parts }),
  });
  return { created, parts, completeRes, body: await completeRes.json() };
}

async function main() {
  console.log('— QR giải mã độc lập: syndrome = 0 + payload round-trip —');
  const itmsLink = 'itms-services://?action=download-manifest&url=' +
    encodeURIComponent(ORIGIN + '/i/AbCdEfGh1234/manifest.plist?t=AbCd1234EfGh56');
  const qrCases = [
    'HELLO-IPA-1', 'x'.repeat(20), 'x'.repeat(30), 'y'.repeat(60),
    'y'.repeat(80), 'z'.repeat(100), 'a'.repeat(120), itmsLink,
    'b'.repeat(180), 'c'.repeat(213),
  ];
  for (const text of qrCases) {
    const dec = decodeQrMatrix(encodeMatrix(text));
    check('QR ' + Buffer.byteLength(text) + ' byte (version ' + dec.version +
      ') giải mã đúng, syndrome = 0',
      dec.errors.length === 0 && dec.payload === text,
      dec.errors.join('; ') + (dec.payload !== text ? ' payload lệch' : ''));
  }

  console.log('— Chế độ không lưu file (không binding R2) —');
  const envNoR2 = {};
  const homeRes = await call(envNoR2, '/');
  const homeHtmlText = await homeRes.text();
  check('Trang chủ 200 + tiếng Việt + mục Lưu IPA trên MediaFire mặc định',
    homeRes.ok && homeHtmlText.includes('Lẩu IPA') &&
    homeHtmlText.includes('3. Lưu IPA trên MediaFire') &&
    homeHtmlText.includes('id="mf-url"') &&
    homeHtmlText.includes('Lưu IPA: MediaFire'));
  check('CSS code không ngắt giữa từ kiểu break-all (lỗi IPA_BUCKET)',
    homeHtmlText.includes('overflow-wrap:anywhere') &&
    !homeHtmlText.includes('word-break:break-all'));
  check('Trang chủ ghi rõ Workers không ký/zsign + IPA chưa ký không cài Safari',
    homeHtmlText.includes('không chạy được zsign') &&
    homeHtmlText.includes('không cài trực tiếp từ Safari'));
  const health = await (await call(envNoR2, '/healthz')).json();
  check('/healthz báo r2Enabled=false + version 1.1.0',
    health.ok && health.r2Enabled === false && health.version === '1.1.0');
  const cfgNoR2 = await (await call(envNoR2, '/api/config')).json();
  check('/api/config báo mediafire=true kể cả khi chưa có R2',
    cfgNoR2.mediafire === true && cfgNoR2.r2Enabled === false);
  const upDisabled = await call(envNoR2, '/api/uploads', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fileName: 'a.ipa', size: 100 }),
  });
  check('Tải lên khi chưa có R2 bị tắt rõ ràng (503, không nút giả)',
    upDisabled.status === 503 &&
    ((await upDisabled.json()).error || '').includes('R2'));
  const installDisabled = await call(envNoR2, '/i/AbCdEfGh1234');
  check('Trang cài khi chưa có R2 trả 503 kèm lý do',
    installDisabled.status === 503 &&
    (await installDisabled.text()).includes('Chưa bật kho lưu file'));

  console.log('— Manifest stateless + kiểm tra tham số —');
  const manifestParams = new URLSearchParams({
    ipa: 'https://cdn.example.com/app.ipa', bid: 'com.example.kiemtra',
    name: 'App Kiểm Tra', version: '1.2.3',
    icon: 'https://cdn.example.com/icon.png',
  });
  const smRes = await call(envNoR2, '/manifest.plist?' + manifestParams);
  const smText = await smRes.text();
  check('Manifest stateless 200 + content-type plist',
    smRes.ok && (smRes.headers.get('content-type') || '').includes('plist'));
  const sm = parsePlist(new TextEncoder().encode(smText));
  const smItem = sm.items && sm.items[0];
  check('Manifest stateless đúng assets + metadata',
    smItem && smItem.assets[0].kind === 'software-package' &&
    smItem.assets[0].url === 'https://cdn.example.com/app.ipa' &&
    smItem.assets[1].kind === 'display-image' &&
    smItem.metadata['bundle-identifier'] === 'com.example.kiemtra' &&
    smItem.metadata['bundle-version'] === '1.2.3' &&
    smItem.metadata.title === 'App Kiểm Tra');
  const badCases = [
    ['ipa http bị từ chối', { ipa: 'http://cdn.example.com/app.ipa', bid: 'com.example.a', name: 'A', version: '1' }],
    ['bid traversal bị từ chối', { ipa: 'https://cdn.example.com/app.ipa', bid: '../evil', name: 'A', version: '1' }],
    ['icon http bị từ chối', { ipa: 'https://cdn.example.com/app.ipa', bid: 'com.example.a', name: 'A', version: '1', icon: 'http://x.example.com/i.png' }],
    ['version lạ bị từ chối', { ipa: 'https://cdn.example.com/app.ipa', bid: 'com.example.a', name: 'A', version: '1;drop' }],
    ['thiếu name bị từ chối', { ipa: 'https://cdn.example.com/app.ipa', bid: 'com.example.a', version: '1' }],
  ];
  for (const [label, params] of badCases) {
    const res = await call(envNoR2, '/manifest.plist?' + new URLSearchParams(params));
    check('Manifest stateless: ' + label, res.status === 400, 'status=' + res.status);
  }
  const xssRes = await call(envNoR2, '/manifest.plist?' + new URLSearchParams({
    ipa: 'https://cdn.example.com/app.ipa', bid: 'com.example.a',
    name: '<script>alert(1)</script>', version: '1',
  }));
  const xssText = await xssRes.text();
  check('Manifest stateless escape XML tên app (không XSS)',
    xssRes.ok && xssText.includes('&lt;script&gt;') && !xssText.includes('<script>'));
  const qrOk = await call(envNoR2, '/qr.svg?text=' + encodeURIComponent(itmsLink));
  check('/qr.svg tạo QR cho link itms-services',
    qrOk.ok && (await qrOk.text()).startsWith('<svg'));
  const qrBad = await call(envNoR2, '/qr.svg?text=' + encodeURIComponent('javascript:alert(1)'));
  check('/qr.svg từ chối nội dung không phải link cài/HTTPS', qrBad.status === 400);
  const profileRes = await call(envNoR2,
    '/udid.mobileconfig?callback=' + encodeURIComponent('https://example.com/udid/callback/abc'));
  const profileText = await profileRes.text();
  check('Profile UDID stateless đúng Profile Service + callback',
    profileRes.ok && profileText.includes('Profile Service') &&
    profileText.includes('https://example.com/udid/callback/abc') &&
    profileText.includes('<string>UDID</string>'));
  const profileBad = await call(envNoR2,
    '/udid.mobileconfig?callback=' + encodeURIComponent('http://example.com/cb'));
  check('Profile UDID từ chối callback http', profileBad.status === 400);

  console.log('— Lõi phân tích phía trình duyệt (/core.js + /app.js) —');
  const coreText = await (await call(envNoR2, '/core.js')).text();
  const appText = await (await call(envNoR2, '/app.js')).text();
  let appSyntaxOk = true;
  try { new vm.Script(appText); } catch { appSyntaxOk = false; }
  check('/app.js đúng cú pháp JS', appSyntaxOk);
  check('/app.js không còn thông báo QR lồng nhau trùng lặp',
    !appText.includes('Link quá dài để tạo mã QR (') &&
    appText.includes('/api/short-link') && appText.includes('/api/mediafire/resolve'));
  const sandbox = {
    console, TextEncoder, TextDecoder, Blob, Response, Request, URL,
    URLSearchParams, DecompressionStream, CompressionStream, btoa, atob,
    crypto, setTimeout, clearTimeout,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(coreText, sandbox);
  const core = sandbox.LauIpaCore;
  check('/core.js nạp được và lộ LauIpaCore.analyzeIpa',
    !!core && typeof core.analyzeIpa === 'function');
  const fixture = makeIpa({ padBytes: 5000 });
  const fixtureReader = async (offset, length) =>
    new Uint8Array(fixture.subarray(offset, offset + length));
  const clientInfo = await core.analyzeIpa(fixtureReader, fixture.length);
  check('Lõi trình duyệt phân tích đúng tên/Bundle ID/phiên bản/iOS',
    clientInfo.name === 'App Kiểm Tra' &&
    clientInfo.bundleId === 'com.example.kiemtra' &&
    clientInfo.version === '1.2.3' && clientInfo.build === '42' &&
    clientInfo.minIos === '15.0');
  check('Lõi trình duyệt nhận diện kiến trúc arm64 + provisioning Enterprise',
    clientInfo.architectures.includes('arm64') &&
    clientInfo.provision && clientInfo.provision.type.startsWith('Enterprise'));
  check('Lõi trình duyệt trích được icon', !!clientInfo.icon);
  let binaryOk = false, binaryNote = '';
  try {
    const bplist = execFileSync('python3', ['-c',
      'import plistlib,sys; sys.stdout.buffer.write(plistlib.dumps({' +
      '"CFBundleDisplayName":"App Binary","CFBundleIdentifier":"com.example.binary",' +
      '"CFBundleShortVersionString":"2.0","CFBundleVersion":"7","MinimumOSVersion":"16.0"},' +
      'fmt=plistlib.FMT_BINARY))'], { maxBuffer: 1024 * 1024 });
    const binIpa = makeIpa({ infoPlist: bplist });
    const binInfo = await core.analyzeIpa(
      async (o, l) => new Uint8Array(binIpa.subarray(o, o + l)), binIpa.length);
    binaryOk = binInfo.name === 'App Binary' &&
      binInfo.bundleId === 'com.example.binary';
  } catch (e) { binaryNote = e.message; }
  check('Đọc được Info.plist binary (bplist00) ở lõi trình duyệt', binaryOk, binaryNote);

  console.log('— Bundle dist/worker.js (file deploy qua API) —');
  const distHealth = await distWorker.fetch(
    new Request(ORIGIN + '/healthz'), {});
  check('dist/worker.js chạy được (healthz)',
    distHealth.ok && (await distHealth.json()).ok === true);
  const distManifest = await distWorker.fetch(new Request(
    ORIGIN + '/manifest.plist?' + manifestParams), {});
  check('dist/worker.js sinh manifest stateless đúng',
    distManifest.ok &&
    (await distManifest.text()).includes('com.example.kiemtra'));


  console.log('— Link cài rút gọn /s/<token> cho mã QR —');
  const shortRes = await call(envNoR2, '/api/short-link', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ipa: 'https://example.com/app.ipa', name: 'App Mẫu',
      bid: 'com.example.app', version: '1.0.0',
    }),
  });
  const shortBody = await shortRes.json();
  check('Tạo link rút gọn 201 + URL vừa sức chứa QR (<=213 byte)',
    shortRes.status === 201 && !!shortBody.shortUrl &&
    Buffer.byteLength(shortBody.shortUrl) <= 213,
    JSON.stringify(shortBody));
  const shortQr = decodeQrMatrix(encodeMatrix(shortBody.shortUrl));
  check('QR link rút gọn giải mã đúng URL, syndrome = 0',
    shortQr.errors.length === 0 && shortQr.payload === shortBody.shortUrl);
  const shortPage = await call(envNoR2, new URL(shortBody.shortUrl).pathname);
  const shortPageText = await shortPage.text();
  check('Trang link rút gọn hiện tên app + nút cài + QR',
    shortPage.ok && shortPageText.includes('App Mẫu') &&
    shortPageText.includes('itms-services://') && shortPageText.includes('<svg'));
  const shortManifest = parsePlist(new TextEncoder().encode(
    await (await call(envNoR2,
      new URL(shortBody.shortUrl).pathname + '/manifest.plist')).text()));
  check('Manifest link rút gọn đúng IPA + metadata',
    shortManifest.items[0].assets[0].url === 'https://example.com/app.ipa' &&
    shortManifest.items[0].metadata['bundle-identifier'] === 'com.example.app');
  const tampered = shortBody.token.slice(0, -1) +
    (shortBody.token.endsWith('0') ? '1' : '0');
  const tamperRes = await call(envNoR2, '/s/' + tampered);
  check('Token bị sửa bị từ chối 400 (checksum)',
    tamperRes.status === 400 &&
    (await tamperRes.text()).includes('bị sửa hoặc hỏng'));
  const shortBad = await call(envNoR2, '/api/short-link', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      ipa: 'http://example.com/app.ipa', name: 'A',
      bid: 'com.example.a', version: '1',
    }),
  });
  check('Link rút gọn từ chối IPA http', shortBad.status === 400);

  console.log('— Lưu IPA trên MediaFire (mock fetch, không tài khoản thật) —');
  const mfFixture = makeIpa({ padBytes: 5000 });
  const mfPages = {
    abc123XYZ9: '<html><a id="downloadButton" href="https://download1234.mediafire.com/hashvalue/abc123XYZ9/KiemTra.ipa">Download</a></html>',
    deleted123: '<html><h1>Invalid or Deleted File</h1></html>',
    private123: '<html><p>This file is currently set to private.</p></html>',
    captcha123: '<html><p>Please verify you are human. captcha</p></html>',
    passw12345: '<html><p>This file is password protected. Enter password:</p></html>',
    norange123: '<html><a href="https://download999.mediafire.com/hashvalue/norange123/KiemTra.ipa">Download</a></html>',
  };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const u = new URL(String(input));
    if (u.hostname === 'www.mediafire.com') {
      const key = u.pathname.split('/').filter(Boolean)[1];
      const html = mfPages[key];
      if (!html) return new Response('not found', { status: 404 });
      return new Response(html, {
        status: key === 'deleted123' ? 404 : 200,
        headers: { 'Content-Type': 'text/html' },
      });
    }
    if (/^download\d*\.mediafire\.com$/.test(u.hostname)) {
      const key = u.pathname.split('/').filter(Boolean)[1];
      if (key === 'norange123') {
        return new Response(mfFixture, {
          status: 200,
          headers: { 'Content-Length': String(mfFixture.length) },
        });
      }
      const range = (init.headers && (init.headers.Range || init.headers.range)) || '';
      const m = /^bytes=(\d*)-(\d*)$/.exec(range);
      if (init.method === 'HEAD') {
        return new Response(null, {
          status: 200, headers: { 'Content-Length': String(mfFixture.length) },
        });
      }
      if (!m) {
        return new Response(mfFixture, {
          status: 200,
          headers: { 'Content-Length': String(mfFixture.length) },
        });
      }
      let start, end;
      if (m[1] === '') {
        const suffix = parseInt(m[2], 10);
        start = Math.max(0, mfFixture.length - suffix);
        end = mfFixture.length - 1;
      } else {
        start = parseInt(m[1], 10);
        end = m[2] === '' ? mfFixture.length - 1
          : Math.min(parseInt(m[2], 10), mfFixture.length - 1);
      }
      if (start >= mfFixture.length || start > end) {
        return new Response(null, {
          status: 416,
          headers: { 'Content-Range': 'bytes */' + mfFixture.length },
        });
      }
      return new Response(mfFixture.subarray(start, end + 1), {
        status: 206,
        headers: {
          'Content-Range': 'bytes ' + start + '-' + end + '/' + mfFixture.length,
          'Content-Length': String(end - start + 1),
        },
      });
    }
    throw new Error('mock fetch: host lạ ' + u.hostname);
  };
  try {
    const mfResolve = await call(envNoR2, '/api/mediafire/resolve', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: 'https://www.mediafire.com/file/abc123XYZ9/KiemTra.ipa/file',
      }),
    });
    const mfBody = await mfResolve.json();
    check('MediaFire resolve 201 + phân tích đúng app qua range read',
      mfResolve.status === 201 && mfBody.app &&
      mfBody.app.name === 'App Kiểm Tra' &&
      mfBody.app.bundleId === 'com.example.kiemtra' &&
      mfBody.app.version === '1.2.3' && mfBody.app.hasIcon === true &&
      mfBody.installUrl === ORIGIN + '/mf/abc123XYZ9',
      JSON.stringify(mfBody).slice(0, 300));
    const mfPage = await call(envNoR2, '/mf/abc123XYZ9');
    const mfPageText = await mfPage.text();
    const mfItms = 'itms-services://?action=download-manifest&url=' +
      encodeURIComponent(ORIGIN + '/mf/abc123XYZ9/manifest.plist');
    check('Trang cài MediaFire: tên app + nút itms + QR + link file gốc',
      mfPage.ok && mfPageText.includes('App Kiểm Tra') &&
      (mfPageText.includes(mfItms.replace(/&/g, '&amp;')) ||
        mfPageText.includes(mfItms)) &&
      mfPageText.includes('<svg') &&
      mfPageText.includes('https://www.mediafire.com/file/abc123XYZ9/file'));
    check('URL trang cài MediaFire vừa sức chứa QR',
      Buffer.byteLength(ORIGIN + '/mf/abc123XYZ9') <= 213);
    const mfManifest = parsePlist(new TextEncoder().encode(
      await (await call(envNoR2, '/mf/abc123XYZ9/manifest.plist')).text()));
    check('Manifest MediaFire trỏ software-package qua proxy Worker',
      mfManifest.items[0].assets[0].url === ORIGIN + '/mf/abc123XYZ9/file.ipa' &&
      mfManifest.items[0].metadata['bundle-identifier'] === 'com.example.kiemtra');
    const mfRange = await call(envNoR2, '/mf/abc123XYZ9/file.ipa',
      { headers: { Range: 'bytes=0-99' } });
    const mfRangeBytes = Buffer.from(await mfRange.arrayBuffer());
    check('Proxy MediaFire Range đầu file 206 đúng byte',
      mfRange.status === 206 && mfRangeBytes.length === 100 &&
      mfRangeBytes.equals(mfFixture.subarray(0, 100)) &&
      (mfRange.headers.get('content-range') || '').startsWith('bytes 0-99/'));
    const mfSuffix = await call(envNoR2, '/mf/abc123XYZ9/file.ipa',
      { headers: { Range: 'bytes=-50' } });
    check('Proxy MediaFire Range đuôi file (suffix) 206',
      mfSuffix.status === 206 &&
      (await mfSuffix.arrayBuffer()).byteLength === 50);
    const mfBadRange = await call(envNoR2, '/mf/abc123XYZ9/file.ipa',
      { headers: { Range: 'bytes=999999999-' } });
    check('Proxy MediaFire Range ngoài file trả 416', mfBadRange.status === 416);
    const mfIcon = await call(envNoR2, '/mf/abc123XYZ9/icon.png');
    check('Icon MediaFire phục vụ đúng PNG',
      mfIcon.ok && (mfIcon.headers.get('content-type') || '').includes('image/png'));

    for (const [key, status, needle] of [
      ['deleted123', 404, 'đã bị xóa'],
      ['private123', 403, 'riêng tư'],
      ['captcha123', 502, 'captcha'],
      ['passw12345', 403, 'mật khẩu'],
    ]) {
      const res = await call(envNoR2, '/api/mediafire/resolve', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: 'https://www.mediafire.com/file/' + key + '/app.ipa/file',
        }),
      });
      const body = await res.json().catch(() => ({}));
      // captcha là lỗi phân tích 502: resolve vẫn tạo trang cài dự phòng,
      // các lỗi link còn lại báo thẳng đúng trạng thái.
      if (key === 'captcha123') {
        check('MediaFire captcha: trang dự phòng kèm lý do captcha',
          res.status === 201 && (body.analysisError || '').includes(needle),
          JSON.stringify(body).slice(0, 200));
      } else {
        check('MediaFire ' + key + ' báo lỗi ' + status + ' đúng nguyên nhân',
          res.status === status && (body.error || '').includes(needle),
          JSON.stringify(body).slice(0, 200));
      }
    }
    for (const [label, badUrl] of [
      ['link thư mục bị từ chối', 'https://www.mediafire.com/folder/abc123XYZ9/ThuMuc'],
      ['host không phải MediaFire bị từ chối', 'https://example.com/file/abc123XYZ9/app.ipa'],
      ['quickkey chứa ký tự lạ bị từ chối', 'https://www.mediafire.com/file/abc-123_XYZ/app.ipa'],
      ['link http bị từ chối', 'http://www.mediafire.com/file/abc123XYZ9/app.ipa'],
      ['link chứa tài khoản bị từ chối', 'https://user:pass@www.mediafire.com/file/abc123XYZ9/app.ipa'],
    ]) {
      const res = await call(envNoR2, '/api/mediafire/resolve', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: badUrl }),
      });
      check('MediaFire: ' + label, res.status === 400, 'status=' + res.status);
    }
    const mfDeletedPage = await call(envNoR2, '/mf/deleted123');
    check('Trang MediaFire file đã xóa trả 404, không hiện form nhập tay',
      mfDeletedPage.status === 404 &&
      !(await mfDeletedPage.text()).includes('name="bid"'));
    const mfBadKey = await call(envNoR2, '/mf/abc-123_XYZ');
    check('Route /mf/ từ chối quickkey lạ (chống open proxy)',
      mfBadKey.status === 400);

    const fbPage = await call(envNoR2, '/mf/norange123');
    const fbText = await fbPage.text();
    check('MediaFire không Range: trang dự phòng nhập tay, không trang chết',
      fbPage.ok && fbText.includes('Chưa phân tích tự động được') &&
      fbText.includes('name="bid"'));
    const fbParams = new URLSearchParams({
      bid: 'com.example.kiemtra', name: 'App Kiểm Tra', version: '1.2.3',
    });
    const fbInstall = await call(envNoR2, '/mf/norange123?' + fbParams);
    const fbInstallText = await fbInstall.text();
    check('MediaFire dự phòng có tham số: nút cài + ghi rõ nhập tay',
      fbInstall.ok && fbInstallText.includes('itms-services://') &&
      fbInstallText.includes('nhập tay'));
    const fbManifest = parsePlist(new TextEncoder().encode(
      await (await call(envNoR2,
        '/mf/norange123/manifest.plist?' + fbParams)).text()));
    check('Manifest MediaFire dự phòng đúng proxy + metadata nhập tay',
      fbManifest.items[0].assets[0].url === ORIGIN + '/mf/norange123/file.ipa' &&
      fbManifest.items[0].metadata.title === 'App Kiểm Tra');
    const fbNoParams = await call(envNoR2, '/mf/norange123/manifest.plist');
    check('Manifest MediaFire thiếu thông tin app trả 400 rõ ràng',
      fbNoParams.status === 400);
  } finally {
    globalThis.fetch = realFetch;
  }

  console.log('— Chế độ R2: tải multipart + phân tích + trang cài —');
  const bucket = new MockR2();
  const env = {
    IPA_BUCKET: bucket,
    ADMIN_TOKEN: 'test-admin-token',
    SESSION_SECRET: 'test-session-secret',
    UPLOAD_PART_BYTES: '65536',
    MAX_IPA_BYTES: String(64 * 1024 * 1024),
    RATE_LIMIT_UPLOADS_PER_HOUR: '100',
  };
  const homeR2 = await (await call(env, '/')).text();
  check('Trang chủ khi có R2: MediaFire chính + R2 phụ hiện mục tải lên',
    homeR2.includes('Lưu IPA: MediaFire + R2') &&
    homeR2.includes('id="mf-url"') && homeR2.includes('up-drop'));
  const ipa = makeIpa({ padBytes: 200000 });
  const up1 = await uploadIpa(env, ipa);
  check('Tạo phiên tải + chia nhiều phần',
    up1.created.partCount >= 3, JSON.stringify(up1.created));
  check('Hoàn tất tải lên trả 201', up1.completeRes.status === 201,
    JSON.stringify(up1.body).slice(0, 300));
  const app = up1.body.app || {};
  check('Phân tích trên R2 đúng tên/Bundle ID/phiên bản/build/iOS',
    app.name === 'App Kiểm Tra' && app.bundleId === 'com.example.kiemtra' &&
    app.version === '1.2.3' && app.build === '42' && app.minIos === '15.0');
  check('Phân tích trên R2 đúng kiến trúc arm64 + provisioning Enterprise',
    (app.architectures || []).includes('arm64') &&
    app.provision && app.provision.type.startsWith('Enterprise') &&
    app.provision.expiresAt.startsWith('2099'));
  check('Trích icon + link cài dùng origin của Worker',
    app.hasIcon === true && app.installUrl === ORIGIN + '/i/' + app.id);
  check('Metadata + IPA + icon đã lưu trong R2, pending đã xóa',
    bucket.objects.has('meta/' + app.id + '.json') &&
    bucket.objects.has('ipa/' + app.id + '.ipa') &&
    bucket.objects.has('icon/' + app.id + '.png') &&
    !bucket.objects.has('pending/' + app.id + '.json'));

  const pageHtmlText = await (await call(env, '/i/' + app.id)).text();
  const expectedItms = 'itms-services://?action=download-manifest&url=' +
    encodeURIComponent(ORIGIN + '/i/' + app.id + '/manifest.plist');
  check('Trang cài có nút itms-services encode đúng',
    pageHtmlText.includes(expectedItms.replace(/&/g, '&amp;')) ||
    pageHtmlText.includes(expectedItms));
  check('Trang cài hiện tên/phiên bản/QR',
    pageHtmlText.includes('App Kiểm Tra') && pageHtmlText.includes('<svg'));
  const manRes = await call(env, '/i/' + app.id + '/manifest.plist');
  const man = parsePlist(new TextEncoder().encode(await manRes.text()));
  const manItem = man.items && man.items[0];
  check('Manifest R2 đúng software-package HTTPS + metadata',
    manRes.ok && manItem &&
    manItem.assets[0].url === ORIGIN + '/i/' + app.id + '/app.ipa' &&
    manItem.metadata['bundle-identifier'] === 'com.example.kiemtra' &&
    manItem.metadata.title === 'App Kiểm Tra');
  const rangeRes = await call(env, '/i/' + app.id + '/app.ipa',
    { headers: { Range: 'bytes=0-99' } });
  check('Tải IPA hỗ trợ Range đầu file (206, 100 byte)',
    rangeRes.status === 206 &&
    (await rangeRes.arrayBuffer()).byteLength === 100 &&
    (rangeRes.headers.get('content-range') || '').startsWith('bytes 0-99/'));
  const suffixRes = await call(env, '/i/' + app.id + '/app.ipa',
    { headers: { Range: 'bytes=-50' } });
  check('Tải IPA hỗ trợ Range đuôi file (suffix)',
    suffixRes.status === 206 &&
    (await suffixRes.arrayBuffer()).byteLength === 50);
  const badRange = await call(env, '/i/' + app.id + '/app.ipa',
    { headers: { Range: 'bytes=999999999-' } });
  check('Range ngoài file trả 416', badRange.status === 416);
  const iconRes = await call(env, '/i/' + app.id + '/icon.png');
  check('Icon phục vụ đúng PNG',
    iconRes.ok && (iconRes.headers.get('content-type') || '').includes('image/png'));

  console.log('— IPA hỏng / nguy hiểm trên R2 —');
  const badUp = await uploadIpa(env, Buffer.from('day khong phai ipa'.repeat(100)));
  check('File không phải IPA bị từ chối 422 kèm lỗi tiếng Việt',
    badUp.completeRes.status === 422 && /IPA|zip/.test(badUp.body.error || ''),
    JSON.stringify(badUp.body));
  check('IPA hỏng bị xóa khỏi kho sau khi từ chối',
    ![...bucket.objects.keys()].some((k) => k.includes(badUp.created.id)));
  const travUp = await uploadIpa(env, makeZip([
    { name: '../evil.txt', data: Buffer.from('x') },
    { name: 'Payload/KiemTra.app/Info.plist', data: infoPlistXml() },
  ]));
  check('Zip chứa path traversal bị từ chối',
    travUp.completeRes.status === 422 && /nguy hiểm/.test(travUp.body.error || ''),
    JSON.stringify(travUp.body));
  const noInfoUp = await uploadIpa(env, makeZip([
    { name: 'Payload/KiemTra.app/KiemTra', data: Buffer.from('x') },
  ]));
  check('IPA thiếu Info.plist báo lỗi cụ thể',
    noInfoUp.completeRes.status === 422 && /Info\.plist/.test(noInfoUp.body.error || ''));
  const expiredProvUp = await uploadIpa(env,
    makeIpa({ expires: '2020-01-01T00:00:00Z' }));
  check('Cảnh báo provisioning đã hết hạn',
    (expiredProvUp.body.app.warnings || []).some((w) => w.includes('hết hạn')));
  const adhocUp = await uploadIpa(env, makeIpa({ allDevices: false }));
  check('Nhận diện Ad Hoc + đếm UDID',
    adhocUp.body.app.provision.type === 'Ad Hoc' &&
    adhocUp.body.app.provision.provisionedDevices === 2);

  console.log('— Hủy tải lên + sai kích thước phần —');
  const abortInit = await (await call(env, '/api/uploads', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fileName: 'a.ipa', size: 200000, expiry: '24h' }),
  })).json();
  const wrongPart = await call(env,
    '/api/uploads/' + abortInit.id + '/parts/1',
    { method: 'PUT', body: Buffer.alloc(10) });
  check('Phần tải sai kích thước bị từ chối 400', wrongPart.status === 400);
  const abortRes = await call(env, '/api/uploads/' + abortInit.id + '/abort',
    { method: 'POST' });
  const statusAfterAbort = await call(env, '/api/uploads/' + abortInit.id);
  check('Hủy tải lên xóa phiên (trạng thái 404)',
    abortRes.ok && statusAfterAbort.status === 404);
  const tooBig = await call(env, '/api/uploads', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fileName: 'a.ipa', size: 65 * 1024 * 1024, expiry: '24h' }),
  });
  check('File vượt giới hạn bị từ chối 413', tooBig.status === 413);

  console.log('— Mật khẩu link + hết hạn link —');
  const pwUp = await uploadIpa(env, makeIpa({ padBytes: 1000 }),
    { password: 'mat-khau-link' });
  const pwApp = pwUp.body.app;
  const lockedPage = await call(env, '/i/' + pwApp.id);
  check('Trang cài có mật khẩu trả 401 + form nhập',
    lockedPage.status === 401 && (await lockedPage.text()).includes('mật khẩu'));
  const lockedManifest = await call(env, '/i/' + pwApp.id + '/manifest.plist');
  check('Manifest bị khóa khi chưa nhập mật khẩu', lockedManifest.status === 401);
  const unlockWrong = await call(env, '/i/' + pwApp.id + '/unlock', {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'password=sai-mat-khau',
  });
  check('Sai mật khẩu bị từ chối 401', unlockWrong.status === 401);
  const unlockOk = await call(env, '/i/' + pwApp.id + '/unlock', {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'password=mat-khau-link',
  });
  const cookie = (unlockOk.headers.get('set-cookie') || '').split(';')[0];
  check('Đúng mật khẩu mở khóa 303 + đặt cookie',
    unlockOk.status === 303 && cookie.includes('lauipa_'));
  const unlockedPage = await (await call(env, '/i/' + pwApp.id,
    { headers: { Cookie: cookie } })).text();
  const tokenMatch = unlockedPage.match(/manifest\.plist%3Ft%3D([^"&]+)/) ||
    unlockedPage.match(/manifest\.plist\?t=([^"&]+)/);
  check('Trang đã mở khóa nhúng token vào manifest URL (iOS không gửi cookie)',
    !!tokenMatch);
  if (tokenMatch) {
    const token = decodeURIComponent(tokenMatch[1]);
    const tokenManifest = await call(env,
      '/i/' + pwApp.id + '/manifest.plist?t=' + encodeURIComponent(token));
    check('Manifest mở được bằng token ngắn hạn', tokenManifest.ok);
    const tokenIpa = await call(env,
      '/i/' + pwApp.id + '/app.ipa?t=' + encodeURIComponent(token),
      { headers: { Range: 'bytes=0-9' } });
    check('IPA tải được bằng token ngắn hạn (Range 206)',
      tokenIpa.status === 206);
  } else {
    check('Manifest mở được bằng token ngắn hạn', false, 'không thấy token');
    check('IPA tải được bằng token ngắn hạn (Range 206)', false, 'không thấy token');
  }
  const metaRaw = JSON.parse(new TextDecoder().decode(
    bucket.objects.get('meta/' + pwApp.id + '.json')));
  check('Metadata chỉ lưu hash mật khẩu, không lưu mật khẩu gốc',
    typeof metaRaw.passwordHash === 'string' &&
    metaRaw.passwordHash.startsWith('pbkdf2$') &&
    !JSON.stringify(metaRaw).includes('mat-khau-link'));

  const expUp = await uploadIpa(env, makeIpa({ padBytes: 1000 }),
    { expiry: '24h' });
  const expId = expUp.body.app.id;
  const expMeta = JSON.parse(new TextDecoder().decode(
    bucket.objects.get('meta/' + expId + '.json')));
  expMeta.expiresAt = Date.now() - 1000;
  bucket.objects.set('meta/' + expId + '.json',
    new TextEncoder().encode(JSON.stringify(expMeta)));
  const expiredPage = await call(env, '/i/' + expId);
  check('Link hết hạn trả 410 và xóa file khỏi kho (kiểm tra lười, không cron)',
    expiredPage.status === 410 &&
    !bucket.objects.has('ipa/' + expId + '.ipa') &&
    !bucket.objects.has('meta/' + expId + '.json'));

  console.log('— UDID qua R2 —');
  const tokenBody = await (await call(env, '/api/udid/token',
    { method: 'POST' })).json();
  check('Tạo token UDID + link profile',
    !!tokenBody.token && tokenBody.profileUrl ===
      ORIGIN + '/udid/' + tokenBody.token + '.mobileconfig');
  const profText = await (await call(env,
    '/udid/' + tokenBody.token + '.mobileconfig')).text();
  check('Profile UDID đúng Profile Service + callback của Worker',
    profText.includes('Profile Service') &&
    profText.includes(ORIGIN + '/udid/callback/' + tokenBody.token));
  const udidPlist = Buffer.from(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>UDID</key><string>00008110-001A2B3C4D5E6F70</string>
<key>PRODUCT</key><string>iPhone15,2</string>
<key>VERSION</key><string>17.4</string>
<key>SERIAL</key><string>ABC123</string>
</dict></plist>`, 'utf8');
  const callbackRes = await call(env, '/udid/callback/' + tokenBody.token, {
    method: 'POST', redirect: 'manual',
    body: Buffer.concat([Buffer.alloc(32, 5), udidPlist, Buffer.alloc(32, 6)]),
  });
  check('Callback UDID nhận + chuyển hướng trang done',
    callbackRes.status === 301);
  const udidEntry = await (await call(env, '/api/udid/' + tokenBody.token)).json();
  check('Lưu đúng UDID/product/version từ callback',
    udidEntry.udid === '00008110-001A2B3C4D5E6F70' &&
    udidEntry.product === 'iPhone15,2' && udidEntry.version === '17.4');

  console.log('— Quản trị —');
  const noAuth = await call(env, '/api/admin/apps');
  check('Admin không token bị 401', noAuth.status === 401);
  const adminHeaders = { Authorization: 'Bearer test-admin-token' };
  const adminApps = await (await call(env, '/api/admin/apps',
    { headers: adminHeaders })).json();
  check('Admin liệt kê app', Array.isArray(adminApps.apps) &&
    adminApps.apps.length >= 3);
  check('Admin không lộ passwordHash',
    !JSON.stringify(adminApps).includes('passwordHash') &&
    !JSON.stringify(adminApps).includes('pbkdf2$'));
  const storage = await (await call(env, '/api/admin/storage',
    { headers: adminHeaders })).json();
  check('Admin xem dung lượng lưu trữ',
    storage.totalBytes > 0 && storage.appCount >= 3);
  const delRes = await call(env, '/api/admin/apps/' + app.id,
    { method: 'DELETE', headers: adminHeaders });
  const gonePage = await call(env, '/i/' + app.id);
  check('Admin xóa app + file, trang cài thành 404',
    delRes.ok && gonePage.status === 404 &&
    !bucket.objects.has('ipa/' + app.id + '.ipa'));
  const envNoAdmin = { ...env };
  delete envNoAdmin.ADMIN_TOKEN;
  const adminDisabled = await call(envNoAdmin, '/api/admin/apps',
    { headers: adminHeaders });
  check('Chưa đặt ADMIN_TOKEN thì quản trị tắt rõ ràng (503)',
    adminDisabled.status === 503 &&
    ((await adminDisabled.json()).error || '').includes('ADMIN_TOKEN'));

  console.log('');
  console.log('Kết quả: ' + passed + ' đạt, ' + failed + ' trượt' +
    (failures.length ? ' — trượt: ' + failures.join('; ') : ''));
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error('Test sập:', err && err.stack || err);
  process.exit(1);
});
