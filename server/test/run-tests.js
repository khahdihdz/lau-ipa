'use strict';
/* Test tích hợp Lẩu IPA — chạy: npm test
   Tạo IPA giả lập đúng cấu trúc, khởi động server thật trên cổng ngẫu nhiên,
   kiểm tra: tải chunk -> phân tích -> manifest -> trang cài -> mật khẩu/hết hạn
   -> UDID callback -> chống SSRF -> admin -> plumbing ký với zsign GIẢ
   (chỉ kiểm tra đường ống, KHÔNG phải ký thật). */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const { crc32 } = require('../lib/png');
const { parsePlist } = require('../lib/plist');
const { encodeMatrix } = require('../lib/qr');

let passed = 0, failed = 0;
const failures = [];
function check(name, condition, extra) {
  if (condition) { passed++; console.log('  ✓ ' + name); }
  else { failed++; failures.push(name); console.log('  ✗ ' + name + (extra ? ' — ' + extra : '')); }
}

// ---------- Zip writer tối thiểu (store, không nén) ----------
function makeZip(entries) {
  const locals = [], centrals = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x800, 6); // UTF-8 flag
    local.writeUInt16LE(0, 8); // store
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x800, 8);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + data.length;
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

// PNG 1x1 đỏ hợp lệ
const ICON_PNG = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489' +
  '0000000a49444154789c63f8cfc0f01f00050001ff89993d1d0000000049454e44ae426082', 'hex');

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
  // Bọc trong byte giả lập CMS/PKCS#7 như file thật
  return Buffer.concat([
    crypto.randomBytes(64), Buffer.from(xml, 'utf8'), crypto.randomBytes(64),
  ]);
}
function makeIpa(options = {}) {
  return makeZip([
    { name: 'Payload/KiemTra.app/Info.plist', data: options.infoPlist || infoPlistXml(options) },
    { name: 'Payload/KiemTra.app/embedded.mobileprovision', data: options.provision || provisionBlob(options) },
    { name: 'Payload/KiemTra.app/AppIcon60x60@2x.png', data: ICON_PNG },
    { name: 'Payload/KiemTra.app/KiemTra', data: Buffer.from('fake-mach-o-binary') },
    // Đệm thêm dữ liệu để file đủ lớn chia nhiều chunk khi test chunk nhỏ
    { name: 'Payload/KiemTra.app/Assets.car', data: crypto.randomBytes(options.padBytes || 0) },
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

async function main() {
  console.log('— QR giải mã độc lập: syndrome = 0 + payload round-trip (hồi quy EC ngược) —');
  const itmsLink = 'itms-services://?action=download-manifest&url=' + encodeURIComponent(
    'https://ipa.example.com.vn/i/AbCdEfGh1234/manifest.plist?t=AbCd1234EfGh56');
  const qrCases = [
    'HELLO-IPA-1',        // 11 byte -> version 1
    'x'.repeat(20),       // version 2
    'x'.repeat(30),       // version 3
    'y'.repeat(60),       // version 4 (2 block)
    'y'.repeat(80),       // version 5
    'z'.repeat(100),      // version 6 (4 block)
    'a'.repeat(120),      // version 7 (có version bits)
    itmsLink,             // link cài thật ~135 ký tự -> version 8 (block không đều)
    'b'.repeat(180),      // version 9
    'c'.repeat(213),      // version 10, tối đa mức M
  ];
  for (const text of qrCases) {
    const dec = decodeQrMatrix(encodeMatrix(text));
    check('QR ' + Buffer.byteLength(text) + ' byte (version ' + dec.version +
      ') giải mã đúng, syndrome = 0',
      dec.errors.length === 0 && dec.payload === text,
      dec.errors.join('; ') + (dec.payload !== text ? ' payload lệch' : ''));
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'lau-ipa-test-'));
  const dataDir = path.join(tmp, 'data');
  // zsign GIẢ: sao chép input -> output, in log. Chỉ kiểm tra plumbing.
  const fakeZsign = path.join(tmp, 'fake-zsign.sh');
  fs.writeFileSync(fakeZsign, `#!/bin/sh
# args theo template test: -k p12 -p password -m provision -o output input
out=""; input=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2;;
    -k|-p|-m|-b|-n) shift 2;;
    *) input="$1"; shift;;
  esac
done
echo "fake-zsign: signing $input -> $out (PLUMBING ONLY)"
cp "$input" "$out"
`, { mode: 0o755 });

  // Chứng chỉ tự ký thật (chỉ để test kiểm tra mật khẩu bằng openssl)
  let p12Path = null;
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', path.join(tmp, 'key.pem'), '-out', path.join(tmp, 'cert.pem'),
      '-days', '365', '-subj', '/CN=Lau IPA Test'], { stdio: 'pipe' });
    p12Path = path.join(tmp, 'test.p12');
    execFileSync('openssl', ['pkcs12', '-export', '-out', p12Path,
      '-inkey', path.join(tmp, 'key.pem'), '-in', path.join(tmp, 'cert.pem'),
      '-passout', 'pass:matkhau-dung'], { stdio: 'pipe' });
  } catch { p12Path = null; }

  const port = 20000 + Math.floor(Math.random() * 20000);
  const base = 'http://127.0.0.1:' + port;
  const env = {
    ...process.env,
    PORT: String(port), HOST: '127.0.0.1', DATA_DIR: dataDir,
    PUBLIC_BASE_URL: 'https://ipa.example.com',
    ADMIN_TOKEN: 'admin-token-test',
    CHUNK_BYTES: '65536',
    ZSIGN_PATH: fakeZsign,
    ZSIGN_ARGS_TEMPLATE: '-k {p12} -p {password} -m {provision} -o {output} {input}',
    RATE_LIMIT_UPLOADS_PER_HOUR: '100',
  };
  const serverProc = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')],
    { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let serverLog = '';
  serverProc.stdout.on('data', (d) => { serverLog += d; });
  serverProc.stderr.on('data', (d) => { serverLog += d; });
  try {
    // Chờ server lên
    let up = false;
    for (let i = 0; i < 50 && !up; i++) {
      try { up = (await fetch(base + '/healthz')).ok; } catch { await new Promise((r) => setTimeout(r, 200)); }
    }
    check('Server khởi động và trả /healthz', up, serverLog);

    const ipa = makeIpa({ padBytes: 200000 });
    async function uploadChunked(buffer, extra = {}) {
      const created = await (await fetch(base + '/api/uploads', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filename: 'KiemTra.ipa', size: buffer.length, expiry: '7d', ...extra }),
      })).json();
      const chunkSize = created.chunkSize;
      // Gửi chunk theo thứ tự ngược để chứng minh server ghép đúng thứ tự
      for (let i = created.chunkCount - 1; i >= 0; i--) {
        const chunk = buffer.subarray(i * chunkSize, Math.min(buffer.length, (i + 1) * chunkSize));
        const res = await fetch(base + '/api/uploads/' + created.uploadId + '/chunks/' + i,
          { method: 'PUT', body: chunk });
        if (!res.ok) throw new Error('chunk ' + i + ' lỗi: ' + (await res.text()));
      }
      const status = await (await fetch(base + '/api/uploads/' + created.uploadId)).json();
      const completeRes = await fetch(base + '/api/uploads/' + created.uploadId + '/complete', { method: 'POST' });
      return { created, status, completeRes, body: await completeRes.json() };
    }

    console.log('— Tải chunk + phân tích IPA —');
    const up1 = await uploadChunked(ipa);
    check('Tạo phiên tải lên + chia chunk', up1.created.chunkCount >= 3, JSON.stringify(up1.created));
    check('Trạng thái tải tiếp báo đủ chunk', up1.status.received.length === up1.created.chunkCount);
    check('Hoàn tất tải lên trả 201', up1.completeRes.status === 201, JSON.stringify(up1.body));
    const app = up1.body.app || {};
    check('Phân tích đúng tên app', app.name === 'App Kiểm Tra', app.name);
    check('Phân tích đúng Bundle ID', app.bundleId === 'com.example.kiemtra', app.bundleId);
    check('Phân tích đúng phiên bản/build/iOS tối thiểu',
      app.version === '1.2.3' && app.build === '42' && app.minIos === '15.0');
    check('Phân tích provisioning Enterprise + hạn',
      app.provision && app.provision.type.startsWith('Enterprise') &&
      app.provision.expiresAt.startsWith('2099'));
    check('Trích được icon', app.hasIcon === true);
    check('Link cài đặt dùng PUBLIC_BASE_URL', (app.installUrl || '').startsWith('https://ipa.example.com/i/'));

    console.log('— Manifest + trang cài đặt —');
    const manifestRes = await fetch(base + '/i/' + app.id + '/manifest.plist');
    const manifestText = await manifestRes.text();
    check('Manifest trả 200 + đúng content-type plist',
      manifestRes.ok && (manifestRes.headers.get('content-type') || '').includes('plist'));
    const manifest = parsePlist(Buffer.from(manifestText));
    const item = manifest.items && manifest.items[0];
    check('Manifest có software-package trỏ tới IPA HTTPS',
      item && item.assets[0].kind === 'software-package' &&
      item.assets[0].url === 'https://ipa.example.com/i/' + app.id + '/app.ipa');
    check('Manifest metadata đúng bundle/version/title',
      item && item.metadata['bundle-identifier'] === 'com.example.kiemtra' &&
      item.metadata['bundle-version'] === '1.2.3' && item.metadata.title === 'App Kiểm Tra');
    const pageHtml = await (await fetch(base + '/i/' + app.id)).text();
    const expectedItms = 'itms-services://?action=download-manifest&url=' +
      encodeURIComponent('https://ipa.example.com/i/' + app.id + '/manifest.plist');
    check('Trang cài đặt có nút itms-services encode đúng',
      pageHtml.includes(expectedItms.replace(/&/g, '&amp;')) || pageHtml.includes(expectedItms));
    check('Trang cài đặt hiện tên/phiên bản/dung lượng',
      pageHtml.includes('App Kiểm Tra') && pageHtml.includes('1.2.3'));
    const qrRes = await fetch(base + '/i/' + app.id + '/qr.svg');
    const qrText = await qrRes.text();
    check('QR SVG sinh tại server (không CDN)', qrRes.ok && qrText.startsWith('<svg'));
    const matrix = encodeMatrix('https://ipa.example.com/i/' + app.id);
    check('Ma trận QR không có ô trống + finder pattern đúng',
      matrix.flat().every((v) => v === 0 || v === 1) &&
      matrix[0][0] === 1 && matrix[0][6] === 1 && matrix[6][0] === 1 && matrix[1][1] === 0);
    const rangeRes = await fetch(base + '/i/' + app.id + '/app.ipa',
      { headers: { Range: 'bytes=0-99' } });
    check('Tải IPA hỗ trợ Range (206, 100 byte)',
      rangeRes.status === 206 && (await rangeRes.arrayBuffer()).byteLength === 100);

    console.log('— IPA hỏng / nguy hiểm —');
    const badUp = await uploadChunked(Buffer.from('day khong phai ipa'.repeat(100)));
    check('File không phải IPA bị từ chối 422 kèm lỗi tiếng Việt',
      badUp.completeRes.status === 422 && /IPA|zip/.test(badUp.body.error || ''), JSON.stringify(badUp.body));
    const traversalIpa = makeZip([
      { name: '../evil.txt', data: Buffer.from('x') },
      { name: 'Payload/KiemTra.app/Info.plist', data: infoPlistXml() },
    ]);
    const travUp = await uploadChunked(traversalIpa);
    check('Zip chứa path traversal bị từ chối',
      travUp.completeRes.status === 422 && /nguy hiểm/.test(travUp.body.error || ''), JSON.stringify(travUp.body));
    const noInfoIpa = makeZip([{ name: 'Payload/KiemTra.app/KiemTra', data: Buffer.from('x') }]);
    const noInfoUp = await uploadChunked(noInfoIpa);
    check('IPA thiếu Info.plist báo lỗi cụ thể',
      noInfoUp.completeRes.status === 422 && /Info\.plist/.test(noInfoUp.body.error || ''));

    console.log('— Binary plist —');
    let binaryOk = false, binaryNote = '';
    try {
      const bplist = execFileSync('python3', ['-c',
        'import plistlib,sys; sys.stdout.buffer.write(plistlib.dumps({' +
        '"CFBundleDisplayName":"App Binary","CFBundleIdentifier":"com.example.binary",' +
        '"CFBundleShortVersionString":"2.0","CFBundleVersion":"7","MinimumOSVersion":"16.0"},' +
        'fmt=plistlib.FMT_BINARY))'], { maxBuffer: 1024 * 1024 });
      const binUp = await uploadChunked(makeIpa({ infoPlist: bplist }));
      binaryOk = binUp.body.app && binUp.body.app.name === 'App Binary' &&
        binUp.body.app.bundleId === 'com.example.binary';
      binaryNote = JSON.stringify(binUp.body).slice(0, 200);
    } catch (e) { binaryNote = 'không có python3/plistlib: ' + e.message; }
    check('Đọc được Info.plist dạng binary (bplist00)', binaryOk, binaryNote);

    console.log('— Provisioning hết hạn / Ad Hoc —');
    const expiredUp = await uploadChunked(makeIpa({ expires: '2020-01-01T00:00:00Z' }));
    check('Cảnh báo provisioning đã hết hạn',
      (expiredUp.body.app.warnings || []).some((w) => w.includes('hết hạn')));
    const adhocUp = await uploadChunked(makeIpa({ allDevices: false }));
    check('Nhận diện Ad Hoc + đếm UDID',
      adhocUp.body.app.provision.type === 'Ad Hoc' &&
      adhocUp.body.app.provision.provisionedDevices === 2);

    console.log('— Mật khẩu link + hết hạn link —');
    const pwUp = await uploadChunked(ipa, { password: 'mat-khau-link' });
    const pwApp = pwUp.body.app;
    const lockedPage = await fetch(base + '/i/' + pwApp.id);
    check('Trang cài có mật khẩu trả 401 + form nhập', lockedPage.status === 401 &&
      (await lockedPage.text()).includes('mật khẩu'));
    const lockedManifest = await fetch(base + '/i/' + pwApp.id + '/manifest.plist');
    check('Manifest bị khóa khi chưa nhập mật khẩu', lockedManifest.status === 401);
    const unlockRes = await fetch(base + '/i/' + pwApp.id + '/unlock', {
      method: 'POST', redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'password=sai-mat-khau',
    });
    check('Sai mật khẩu bị từ chối 401', unlockRes.status === 401);
    const unlockOk = await fetch(base + '/i/' + pwApp.id + '/unlock', {
      method: 'POST', redirect: 'manual',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'password=mat-khau-link',
    });
    const cookie = (unlockOk.headers.get('set-cookie') || '').split(';')[0];
    check('Đúng mật khẩu mở khóa + đặt cookie', unlockOk.status === 303 && cookie.includes('lauipa_'));
    const unlockedPage = await (await fetch(base + '/i/' + pwApp.id,
      { headers: { Cookie: cookie } })).text();
    check('Trang đã mở khóa nhúng token vào manifest URL (iOS không gửi cookie)',
      unlockedPage.includes('manifest.plist%3Ft%3D') || unlockedPage.includes('manifest.plist?t='));
    const tokenMatch = unlockedPage.match(/manifest\.plist%3Ft%3D([^"&]+)/);
    if (tokenMatch) {
      const tokenManifest = await fetch(base + '/i/' + pwApp.id + '/manifest.plist?t=' +
        decodeURIComponent(tokenMatch[1]));
      check('Manifest mở được bằng token ngắn hạn', tokenManifest.ok);
    } else {
      check('Manifest mở được bằng token ngắn hạn', false, 'không thấy token trong trang');
    }
    const shortUp = await uploadChunked(ipa, { expiresInSeconds: 1, expiry: undefined });
    await new Promise((r) => setTimeout(r, 1200));
    const expiredPage = await fetch(base + '/i/' + shortUp.body.app.id);
    check('Link hết hạn trả 410 và xóa file', expiredPage.status === 410 &&
      !fs.existsSync(path.join(dataDir, 'files', shortUp.body.app.id + '.ipa')));

    console.log('— Chống SSRF khi tải từ link —');
    for (const badUrl of ['https://127.0.0.1/app.ipa', 'https://169.254.169.254/latest/meta-data/',
      'http://example.com/app.ipa', 'https://[::1]/app.ipa']) {
      const res = await fetch(base + '/api/fetch-url', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: badUrl }),
      });
      const body = await res.json();
      check('Chặn SSRF: ' + badUrl, res.status === 422 && !!body.error, JSON.stringify(body));
    }

    console.log('— UDID —');
    const tokenRes = await (await fetch(base + '/api/udid/token', { method: 'POST' })).json();
    check('Tạo token UDID + link profile', !!tokenRes.token &&
      tokenRes.profileUrl.endsWith('.mobileconfig'));
    const profileText = await (await fetch(base + '/udid/' + tokenRes.token + '.mobileconfig')).text();
    const profile = parsePlist(Buffer.from(profileText));
    check('Profile .mobileconfig đúng Profile Service + callback + UDID attribute',
      profile.PayloadType === 'Profile Service' &&
      profile.PayloadContent.URL === 'https://ipa.example.com/udid/callback/' + tokenRes.token &&
      profile.PayloadContent.DeviceAttributes.includes('UDID'));
    const callbackBody = Buffer.concat([
      crypto.randomBytes(32),
      Buffer.from(`<?xml version="1.0"?><plist version="1.0"><dict>
        <key>UDID</key><string>00008110-001A2B3C4D5E6F70</string>
        <key>PRODUCT</key><string>iPhone15,2</string>
        <key>VERSION</key><string>17.4</string>
        <key>SERIAL</key><string>ABC123XYZ</string></dict></plist>`),
      crypto.randomBytes(32),
    ]);
    const callbackRes = await fetch(base + '/udid/callback/' + tokenRes.token,
      { method: 'POST', body: callbackBody, redirect: 'manual' });
    check('Callback UDID nhận + chuyển hướng trang done', callbackRes.status === 301);
    const udidEntry = await (await fetch(base + '/api/udid/' + tokenRes.token)).json();
    check('Lưu đúng UDID/product/version từ callback',
      udidEntry.udid === '00008110-001A2B3C4D5E6F70' &&
      udidEntry.product === 'iPhone15,2' && udidEntry.version === '17.4');

    console.log('— Admin —');
    const noAuth = await fetch(base + '/api/admin/apps');
    check('Admin không token bị 401', noAuth.status === 401);
    const adminApps = await (await fetch(base + '/api/admin/apps',
      { headers: { Authorization: 'Bearer admin-token-test' } })).json();
    check('Admin liệt kê app', Array.isArray(adminApps.apps) && adminApps.apps.length >= 3);
    check('Admin không lộ passwordHash',
      adminApps.apps.every((a) => !('passwordHash' in a)));
    const storage = await (await fetch(base + '/api/admin/storage',
      { headers: { Authorization: 'Bearer admin-token-test' } })).json();
    check('Admin xem dung lượng lưu trữ', storage.totalBytes > 0 && storage.appCount >= 3);
    const delRes = await fetch(base + '/api/admin/apps/' + adhocUp.body.app.id,
      { method: 'DELETE', headers: { Authorization: 'Bearer admin-token-test' } });
    check('Admin xóa app + file', delRes.ok &&
      !fs.existsSync(path.join(dataDir, 'files', adhocUp.body.app.id + '.ipa')));

    console.log('— Ký lại (plumbing với zsign GIẢ, không phải ký thật) —');
    async function signJob({ provision, password }) {
      const created = await (await fetch(base + '/api/sign-jobs', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ appId: app.id, expiry: '7d' }),
      })).json();
      await fetch(base + '/api/sign-jobs/' + created.jobId + '/p12',
        { method: 'PUT', body: fs.readFileSync(p12Path) });
      await fetch(base + '/api/sign-jobs/' + created.jobId + '/provision',
        { method: 'PUT', body: provision });
      await fetch(base + '/api/sign-jobs/' + created.jobId + '/start', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      for (let i = 0; i < 50; i++) {
        const job = await (await fetch(base + '/api/sign-jobs/' + created.jobId)).json();
        if (job.status === 'done' || job.status === 'error') return job;
        await new Promise((r) => setTimeout(r, 200));
      }
      throw new Error('Việc ký không kết thúc');
    }
    if (!p12Path) {
      check('Tạo chứng chỉ test bằng openssl', false, 'openssl không chạy được');
    } else {
      const wrongPw = await signJob({ provision: provisionBlob(), password: 'sai-mat-khau' });
      check('Sai mật khẩu .p12 báo lỗi rõ ràng',
        wrongPw.status === 'error' && /Mật khẩu chứng chỉ/.test(wrongPw.error || ''), wrongPw.error);
      const mismatch = await signJob({
        provision: provisionBlob({ bundlePattern: 'com.khac.app' }), password: 'matkhau-dung',
      });
      check('Bundle ID không khớp provisioning báo lỗi trước khi ký',
        mismatch.status === 'error' && /Bundle ID không khớp/.test(mismatch.error || ''), mismatch.error);
      const expiredProv = await signJob({
        provision: provisionBlob({ expires: '2020-01-01T00:00:00Z' }), password: 'matkhau-dung',
      });
      check('Provisioning hết hạn báo lỗi khi ký',
        expiredProv.status === 'error' && /hết hạn/.test(expiredProv.error || ''), expiredProv.error);
      const okJob = await signJob({ provision: provisionBlob(), password: 'matkhau-dung' });
      check('Plumbing ký chạy hết đường ống + tạo app mới (zsign giả)',
        okJob.status === 'done' && !!okJob.resultAppId, JSON.stringify(okJob).slice(0, 300));
      check('Log ký không lộ mật khẩu',
        !okJob.log.join('\n').includes('matkhau-dung'));
      const tmpLeftovers = fs.readdirSync(path.join(dataDir, 'tmp'))
        .filter((n) => n.startsWith('sign-'));
      check('Thư mục tạm chứa chứng chỉ bị xóa sau khi ký', tmpLeftovers.length === 0,
        tmpLeftovers.join(','));
    }

    console.log('— Giao diện —');
    const home = await (await fetch(base + '/')).text();
    check('Trang chủ tiếng Việt + kéo-thả + hướng dẫn',
      home.includes('Lẩu IPA') && home.includes('Kéo-thả') && home.includes('Tin cậy'));
    const configRes = await (await fetch(base + '/api/config')).json();
    check('/api/config báo HTTPS sẵn sàng + ký đã cấu hình',
      configRes.httpsReady === true && configRes.signingConfigured === true);
  } finally {
    serverProc.kill('SIGTERM');
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log('\nKết quả: ' + passed + ' đạt, ' + failed + ' trượt, tổng ' + (passed + failed) + ' kiểm tra.');
  if (failures.length) console.log('Trượt: ' + failures.join('; '));
  process.exit(failed ? 1 : 0);
}
main().catch((err) => {
  console.error('Test sập:', err);
  process.exit(1);
});
