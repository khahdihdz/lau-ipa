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

export {
  escapeHtml, escapeXml, formatBytes, bytesToBase64, base64ToBytes,
  bytesToHex, hexToBytes, randomId, timingSafeEqualStr,
  inflateRawBytes, deflateZlibBytes,
  buildManifestPlist, buildItmsLink, buildMobileconfig,
};
