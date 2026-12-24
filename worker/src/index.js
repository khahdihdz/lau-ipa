/* Lẩu IPA — bản Cloudflare Workers.
   Hai chế độ trong cùng một Worker:
   - Không có binding R2: chế độ không lưu file (phân tích IPA trong trình
     duyệt, manifest stateless cho IPA đã host HTTPS, QR, UDID profile).
   - Có binding IPA_BUCKET (R2): thêm tải IPA lên kho, trang cài riêng,
     UDID callback, quản trị.
   Workers không chạy được zsign/binary nên không ký lại tại đây; ký lại dùng
   bản server VPS/Docker trong thư mục server/ của repo. */
import {
  escapeHtml, formatBytes, bytesToHex, hexToBytes, randomId,
  timingSafeEqualStr, buildManifestPlist, buildItmsLink, buildMobileconfig,
} from './lib/util.js';
import { parseEmbeddedPlist } from './lib/plist.js';
import { analyzeIpa } from './lib/ipa.js';
import { qrSvg } from './lib/qr.js';
import {
  coreJsSource, homeHtml, installPageHtml, passwordPageHtml, udidDoneHtml,
  adminHtml, pageShell,
} from './ui.js';
import { appJsSource } from './client.js';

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
  'Kho lưu file (R2) chưa được bật trên bản web này. Chủ web cần bật R2, ' +
  'tạo bucket lau-ipa và gắn binding IPA_BUCKET (xem README). ' +
  'Phân tích IPA và tạo link cho IPA đã host HTTPS vẫn dùng được.';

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
function statelessManifest(url) {
  const ipa = url.searchParams.get('ipa') || '';
  const bid = url.searchParams.get('bid') || '';
  const name = url.searchParams.get('name') || '';
  const version = url.searchParams.get('version') || '';
  const icon = url.searchParams.get('icon') || '';
  let err = validateHttpsUrl(ipa, 'Link IPA');
  if (!err && icon) err = validateHttpsUrl(icon, 'Link icon');
  if (!err && (!/^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$/.test(bid) || bid.includes('..'))) {
    err = 'Bundle ID (bid) không hợp lệ';
  }
  if (!err && (!name || name.length > 200 || /[\u0000-\u001f\u007f]/.test(name))) {
    err = 'Tên app (name) không hợp lệ (1–200 ký tự)';
  }
  if (!err && !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(version)) {
    err = 'Phiên bản (version) không hợp lệ';
  }
  if (err) return errorJson(400, err);
  const body = buildManifestPlist({
    ipaUrl: ipa, iconUrl: icon || null, bundleId: bid, version, name,
  });
  return respond(body, 200, {
    'Content-Type': 'text/x-plist; charset=utf-8',
    'Cache-Control': 'no-store',
  });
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
      return jsonResponse({ ok: true, r2Enabled, version: '1.0.0' });
    }
    if (request.method === 'GET' && url.pathname === '/api/config') {
      return jsonResponse({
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

    const needsR2 =
      (parts[0] === 'api' && parts[1] === 'uploads') ||
      (parts[0] === 'api' && parts[1] === 'udid') ||
      parts[0] === 'udid' ||
      (parts[0] === 'api' && parts[1] === 'admin') ||
      (parts[0] === 'i' && parts[1]);
    if (needsR2 && !r2Enabled) {
      if (parts[0] === 'i') {
        return htmlResponse(pageShell('Chưa bật kho lưu file — Lẩu IPA',
          '<main><section class="card"><h1>Chưa bật kho lưu file (R2)</h1><p>' +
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

export { handleFetch };
export default { fetch: handleFetch };
