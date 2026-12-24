'use strict';
/* Lẩu IPA — server cài đặt app iOS từ file .ipa (sideload / OTA).
   Plain Node.js, zero dependencies. Config hoàn toàn qua biến môi trường.
   Xem README.md để deploy và hiểu giới hạn thật của iOS OTA. */
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');
const { spawn } = require('child_process');
const { analyzeIpa } = require('./lib/ipa');
const { parseEmbeddedPlist, escapeXml } = require('./lib/plist');
const { qrSvg } = require('./lib/qr');

const CONFIG = {
  port: parseInt(process.env.PORT || '3000', 10),
  host: process.env.HOST || '0.0.0.0',
  dataDir: path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data')),
  publicBaseUrl: (process.env.PUBLIC_BASE_URL || '').replace(/\/+$/, ''),
  maxIpaBytes: parseInt(process.env.MAX_IPA_BYTES || String(2 * 1024 * 1024 * 1024), 10),
  chunkBytes: parseInt(process.env.CHUNK_BYTES || String(4 * 1024 * 1024), 10),
  adminToken: process.env.ADMIN_TOKEN || '',
  zsignPath: process.env.ZSIGN_PATH || '',
  // Template lệnh ký, ví dụ (PHẢI tự kiểm chứng bằng `zsign -h` trên bản build của bạn):
  //   {p12} {password} {provision} {input} {output} {bundleId} {name}
  // Không đặt template = tính năng ký bị tắt, server báo rõ thay vì đoán flag.
  zsignArgsTemplate: process.env.ZSIGN_ARGS_TEMPLATE || '',
  opensslPath: process.env.OPENSSL_PATH || 'openssl',
  rateLimitPerHour: parseInt(process.env.RATE_LIMIT_UPLOADS_PER_HOUR || '20', 10),
  trustProxy: process.env.TRUST_PROXY === '1',
};
const FILES_DIR = path.join(CONFIG.dataDir, 'files');
const ICONS_DIR = path.join(CONFIG.dataDir, 'icons');
const TMP_DIR = path.join(CONFIG.dataDir, 'tmp');
for (const d of [CONFIG.dataDir, FILES_DIR, ICONS_DIR, TMP_DIR]) {
  fs.mkdirSync(d, { recursive: true });
}
if (!CONFIG.publicBaseUrl) {
  CONFIG.publicBaseUrl = 'http://localhost:' + CONFIG.port;
  console.warn('[Lẩu IPA] CẢNH BÁO: chưa đặt PUBLIC_BASE_URL — link cài đặt sẽ dùng ' + CONFIG.publicBaseUrl +
    ' và iPhone KHÔNG cài OTA được qua địa chỉ này. Hãy đặt PUBLIC_BASE_URL=https://ten-mien-cua-ban');
} else if (!CONFIG.publicBaseUrl.startsWith('https://')) {
  console.warn('[Lẩu IPA] CẢNH BÁO: PUBLIC_BASE_URL không phải HTTPS (' + CONFIG.publicBaseUrl +
    ') — iOS bắt buộc HTTPS cho cài đặt OTA, iPhone sẽ từ chối cài.');
}

// ---------- Store (JSON file, ghi nguyên tử) ----------
const STORE_FILE = path.join(CONFIG.dataDir, 'apps.json');
const UDID_FILE = path.join(CONFIG.dataDir, 'udids.json');
function loadJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function saveJson(file, data) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, file);
}
let apps = loadJson(STORE_FILE, {}); // id -> record
let udidTokens = loadJson(UDID_FILE, {}); // token -> {udid, product, version, serial, createdAt, expiresAt}
const persistApps = () => saveJson(STORE_FILE, apps);
const persistUdids = () => saveJson(UDID_FILE, udidTokens);

// Secret ký token/cookie: từ env hoặc tự sinh và lưu trong DATA_DIR (0600).
let sessionSecret = process.env.SESSION_SECRET || '';
if (!sessionSecret) {
  const secretFile = path.join(CONFIG.dataDir, '.session-secret');
  try { sessionSecret = fs.readFileSync(secretFile, 'utf8').trim(); } catch { /* tạo mới */ }
  if (!sessionSecret) {
    sessionSecret = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(secretFile, sessionSecret, { mode: 0o600 });
  }
}
function hmac(data) {
  return crypto.createHmac('sha256', sessionSecret).update(data).digest('hex');
}
function makeAccessToken(appId, ttlSeconds) {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  return exp + '.' + hmac(appId + '.' + exp);
}
function verifyAccessToken(appId, token) {
  if (!token || typeof token !== 'string') return false;
  const [expStr, sig] = token.split('.');
  const exp = parseInt(expStr, 10);
  if (!exp || exp < Date.now() / 1000 || !sig) return false;
  const expected = hmac(appId + '.' + exp);
  return sig.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

// ---------- Helpers ----------
const ID_RE = /^[A-Za-z0-9_-]{6,32}$/;
function newId() {
  return crypto.randomBytes(9).toString('base64url').replace(/[-_]/g, 'x').slice(0, 12);
}
function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function formatBytes(n) {
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toFixed(v >= 100 ? 0 : 1) + ' ' + units[i];
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return salt + ':' + hash;
}
function verifyPassword(password, stored) {
  if (!stored || !password) return false;
  const [salt, hash] = stored.split(':');
  const candidate = crypto.scryptSync(password, salt, 64).toString('hex');
  return candidate.length === hash.length &&
    crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(hash));
}
function clientIp(req) {
  if (CONFIG.trustProxy && req.headers['x-forwarded-for']) {
    return String(req.headers['x-forwarded-for']).split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}
const uploadHits = new Map(); // ip -> [timestamps]
function rateLimited(ip) {
  const now = Date.now();
  const hits = (uploadHits.get(ip) || []).filter((t) => now - t < 3600000);
  if (hits.length >= CONFIG.rateLimitPerHour) { uploadHits.set(ip, hits); return true; }
  hits.push(now);
  uploadHits.set(ip, hits);
  return false;
}
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}
function sendError(res, status, message) {
  sendJson(res, status, { error: message });
}
function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Dữ liệu gửi lên quá lớn'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
async function readJson(req) {
  const buf = await readBody(req, 1024 * 1024);
  if (!buf.length) return {};
  try { return JSON.parse(buf.toString('utf8')); }
  catch { throw Object.assign(new Error('JSON không hợp lệ'), { status: 400 }); }
}
function publicApp(record) {
  const { passwordHash, fileName, ...rest } = record;
  return { ...rest, hasPassword: !!passwordHash, installUrl: CONFIG.publicBaseUrl + '/i/' + record.id };
}
function isExpired(record) {
  return record.expiresAt && Date.now() > record.expiresAt;
}
async function deleteApp(id) {
  const record = apps[id];
  if (!record) return false;
  delete apps[id];
  persistApps();
  await fs.promises.rm(path.join(FILES_DIR, id + '.ipa'), { force: true });
  await fs.promises.rm(path.join(ICONS_DIR, id + '.png'), { force: true });
  return true;
}
async function cleanupExpired() {
  let removed = 0;
  for (const id of Object.keys(apps)) {
    if (isExpired(apps[id])) { await deleteApp(id); removed++; }
  }
  const now = Date.now();
  for (const token of Object.keys(udidTokens)) {
    if (udidTokens[token].expiresAt < now) delete udidTokens[token];
  }
  persistUdids();
  // Dọn thư mục upload dở quá 24 giờ
  try {
    for (const name of await fs.promises.readdir(TMP_DIR)) {
      const p = path.join(TMP_DIR, name);
      const st = await fs.promises.stat(p).catch(() => null);
      if (st && now - st.mtimeMs > 24 * 3600000) {
        await fs.promises.rm(p, { recursive: true, force: true });
      }
    }
  } catch { /* bỏ qua */ }
  return removed;
}

function expiryFromInput(body) {
  if (body && Number.isFinite(body.expiresInSeconds) && body.expiresInSeconds > 0) {
    return Date.now() + body.expiresInSeconds * 1000;
  }
  const choice = body && body.expiry;
  if (choice === '24h') return Date.now() + 24 * 3600000;
  if (choice === '7d') return Date.now() + 7 * 24 * 3600000;
  return null; // never
}

async function registerApp(ipaPath, { originalName, expiry, password }) {
  const analysis = await analyzeIpa(ipaPath);
  const id = newId();
  const dest = path.join(FILES_DIR, id + '.ipa');
  await fs.promises.rename(ipaPath, dest).catch(async () => {
    await fs.promises.copyFile(ipaPath, dest);
    await fs.promises.rm(ipaPath, { force: true });
  });
  const stat = await fs.promises.stat(dest);
  if (analysis.icon) {
    await fs.promises.writeFile(path.join(ICONS_DIR, id + '.png'), analysis.icon);
  }
  const record = {
    id,
    name: analysis.name,
    bundleId: analysis.bundleId,
    version: analysis.version,
    build: analysis.build,
    minIos: analysis.minIos,
    size: stat.size,
    originalName: originalName || null,
    hasIcon: !!analysis.icon,
    provision: analysis.provision,
    provisionError: analysis.provisionError,
    warnings: analysis.warnings,
    createdAt: Date.now(),
    expiresAt: expiry || null,
    passwordHash: password ? hashPassword(password) : null,
  };
  apps[id] = record;
  persistApps();
  return record;
}

// ---------- SSRF-safe fetch of a direct IPA URL ----------
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true; // link-local + cloud metadata
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast/reserved
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fe8') || lower.startsWith('fe9') ||
        lower.startsWith('fea') || lower.startsWith('feb')) return true; // fe80::/10
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // unique local
    if (lower.startsWith('::ffff:')) return isPrivateIp(lower.slice(7));
    return false;
  }
  return true; // không parse được thì chặn
}
async function fetchIpaUrl(urlString, destPath) {
  let current = urlString;
  for (let redirect = 0; redirect <= 3; redirect++) {
    let url;
    try { url = new URL(current); } catch { throw new Error('Link IPA không hợp lệ'); }
    if (url.protocol !== 'https:') throw new Error('Chỉ chấp nhận link IPA qua HTTPS');
    const hostname = url.hostname;
    let addresses;
    if (net.isIP(hostname)) {
      addresses = [{ address: hostname, family: net.isIPv6(hostname) ? 6 : 4 }];
    } else {
      addresses = await dns.lookup(hostname, { all: true }).catch(() => {
        throw new Error('Không phân giải được tên miền của link IPA');
      });
    }
    if (!addresses.length || addresses.some((a) => isPrivateIp(a.address))) {
      throw new Error('Link IPA trỏ tới địa chỉ IP nội bộ/riêng tư — bị chặn vì an toàn (SSRF)');
    }
    const pinned = addresses[0];
    const result = await new Promise((resolve, reject) => {
      const req = https.request({
        hostname,
        port: url.port || 443,
        path: url.pathname + url.search,
        method: 'GET',
        servername: hostname,
        // Ghim IP đã kiểm chứng để chống DNS rebinding (TOCTOU).
        lookup: (host, opts, cb) => {
          if (typeof opts === 'function') { cb = opts; opts = {}; }
          if (opts && opts.all) cb(null, [pinned]);
          else cb(null, pinned.address, pinned.family);
        },
        headers: { 'User-Agent': 'LauIPA/1.0', Accept: '*/*' },
        timeout: 30000,
      }, (res) => resolve(res));
      req.on('timeout', () => req.destroy(new Error('Tải IPA từ link bị quá thời gian chờ')));
      req.on('error', reject);
      req.end();
    });
    if ([301, 302, 303, 307, 308].includes(result.statusCode)) {
      const location = result.headers.location;
      result.resume();
      if (!location) throw new Error('Link IPA chuyển hướng nhưng thiếu địa chỉ đích');
      current = new URL(location, current).toString();
      continue;
    }
    if (result.statusCode !== 200) {
      result.resume();
      throw new Error('Tải IPA từ link thất bại: máy chủ nguồn trả HTTP ' + result.statusCode);
    }
    const declared = parseInt(result.headers['content-length'] || '0', 10);
    if (declared > CONFIG.maxIpaBytes) {
      result.resume();
      throw new Error('File IPA từ link vượt giới hạn dung lượng ' + formatBytes(CONFIG.maxIpaBytes));
    }
    await new Promise((resolve, reject) => {
      const out = fs.createWriteStream(destPath);
      let total = 0;
      const timer = setTimeout(() => {
        result.destroy(new Error('Tải IPA từ link bị quá thời gian (120 giây)'));
      }, 120000);
      result.on('data', (chunk) => {
        total += chunk.length;
        if (total > CONFIG.maxIpaBytes) {
          result.destroy(new Error('File IPA từ link vượt giới hạn dung lượng ' + formatBytes(CONFIG.maxIpaBytes)));
        }
      });
      result.pipe(out);
      out.on('finish', () => { clearTimeout(timer); resolve(); });
      out.on('error', (e) => { clearTimeout(timer); reject(e); });
      result.on('error', (e) => { clearTimeout(timer); out.destroy(); reject(e); });
    });
    return;
  }
  throw new Error('Link IPA chuyển hướng quá nhiều lần');
}

// ---------- Chunked uploads ----------
const uploads = new Map(); // uploadId -> {dir, filename, size, expiry, password, received:Set}
async function handleUploadRoutes(req, res, parts) {
  // POST /api/uploads
  if (req.method === 'POST' && parts.length === 2) {
    if (rateLimited(clientIp(req))) return sendError(res, 429, 'Bạn tải lên quá nhiều lần trong 1 giờ, hãy thử lại sau');
    const body = await readJson(req);
    const size = Number(body.size);
    if (!Number.isFinite(size) || size <= 0) return sendError(res, 400, 'Thiếu dung lượng file IPA');
    if (size > CONFIG.maxIpaBytes) {
      return sendError(res, 413, 'File IPA vượt giới hạn ' + formatBytes(CONFIG.maxIpaBytes));
    }
    if (!/\.ipa$/i.test(body.filename || '')) return sendError(res, 400, 'Chỉ chấp nhận file .ipa');
    const uploadId = newId();
    const dir = path.join(TMP_DIR, 'upload-' + uploadId);
    await fs.promises.mkdir(dir, { recursive: true });
    uploads.set(uploadId, {
      dir, filename: body.filename, size,
      expiry: expiryFromInput(body),
      password: body.password || null,
      received: new Set(),
      chunkCount: Math.ceil(size / CONFIG.chunkBytes),
    });
    return sendJson(res, 201, { uploadId, chunkSize: CONFIG.chunkBytes, chunkCount: Math.ceil(size / CONFIG.chunkBytes) });
  }
  const uploadId = parts[2];
  const upload = uploads.get(uploadId);
  if (!upload || !ID_RE.test(uploadId)) return sendError(res, 404, 'Phiên tải lên không tồn tại hoặc đã hết hạn');
  // GET /api/uploads/:id — trạng thái để tải tiếp
  if (req.method === 'GET' && parts.length === 3) {
    return sendJson(res, 200, {
      uploadId, size: upload.size, chunkSize: CONFIG.chunkBytes,
      chunkCount: upload.chunkCount, received: [...upload.received].sort((a, b) => a - b),
    });
  }
  // PUT /api/uploads/:id/chunks/:index
  if (req.method === 'PUT' && parts.length === 5 && parts[3] === 'chunks') {
    const index = parseInt(parts[4], 10);
    if (!Number.isInteger(index) || index < 0 || index >= upload.chunkCount) {
      return sendError(res, 400, 'Số thứ tự phần tải lên không hợp lệ');
    }
    const expected = index === upload.chunkCount - 1
      ? upload.size - index * CONFIG.chunkBytes
      : CONFIG.chunkBytes;
    const buf = await readBody(req, CONFIG.chunkBytes + 1024);
    if (buf.length !== expected) {
      return sendError(res, 400, 'Phần ' + index + ' có dung lượng ' + buf.length + ', mong đợi ' + expected);
    }
    await fs.promises.writeFile(path.join(upload.dir, 'part-' + index), buf);
    upload.received.add(index);
    return sendJson(res, 200, { ok: true, received: upload.received.size, chunkCount: upload.chunkCount });
  }
  // POST /api/uploads/:id/complete
  if (req.method === 'POST' && parts.length === 4 && parts[3] === 'complete') {
    if (upload.received.size !== upload.chunkCount) {
      return sendError(res, 400, 'Chưa tải đủ các phần: ' + upload.received.size + '/' + upload.chunkCount);
    }
    const assembled = path.join(upload.dir, 'assembled.ipa');
    const out = fs.createWriteStream(assembled);
    for (let i = 0; i < upload.chunkCount; i++) {
      await new Promise((resolve, reject) => {
        const rs = fs.createReadStream(path.join(upload.dir, 'part-' + i));
        rs.on('error', reject);
        rs.on('end', resolve);
        rs.pipe(out, { end: false });
      });
    }
    await new Promise((resolve) => out.end(resolve));
    try {
      const record = await registerApp(assembled, {
        originalName: upload.filename, expiry: upload.expiry, password: upload.password,
      });
      uploads.delete(uploadId);
      await fs.promises.rm(upload.dir, { recursive: true, force: true });
      return sendJson(res, 201, { app: publicApp(record) });
    } catch (err) {
      uploads.delete(uploadId);
      await fs.promises.rm(upload.dir, { recursive: true, force: true });
      return sendError(res, 422, err.message);
    }
  }
  // DELETE /api/uploads/:id
  if (req.method === 'DELETE' && parts.length === 3) {
    uploads.delete(uploadId);
    await fs.promises.rm(upload.dir, { recursive: true, force: true });
    return sendJson(res, 200, { ok: true });
  }
  return sendError(res, 404, 'Không tìm thấy API tải lên');
}

// ---------- Signing jobs ----------
const signJobs = new Map(); // jobId -> {status, log:[], appId, resultAppId, error, dir, bundleId, name, expiry, password}
let signQueue = Promise.resolve();
function jobLog(job, line, secret) {
  let text = String(line);
  if (secret) text = text.split(secret).join('***');
  for (const l of text.split(/\r?\n/)) {
    if (l.trim()) job.log.push(l);
  }
  if (job.log.length > 500) job.log.splice(0, job.log.length - 500);
}
function signingConfigured() {
  return !!(CONFIG.zsignPath && CONFIG.zsignArgsTemplate);
}
async function checkP12(job, p12Path, password) {
  // Kiểm chứng mật khẩu + hạn chứng chỉ bằng openssl, mật khẩu qua stdin
  // (không nằm trên dòng lệnh). Nếu thiếu openssl thì bỏ qua kèm cảnh báo.
  return new Promise((resolve) => {
    const proc = spawn(CONFIG.opensslPath,
      ['pkcs12', '-in', p12Path, '-passin', 'stdin', '-clcerts', '-nokeys'],
      { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = '';
    proc.stdout.on('data', (d) => { out += d; });
    proc.stderr.on('data', (d) => { err += d; });
    proc.on('error', () => {
      jobLog(job, 'Cảnh báo: không chạy được openssl để kiểm tra chứng chỉ trước, sẽ để công cụ ký tự báo lỗi.');
      resolve({ ok: true, skipped: true });
    });
    proc.on('close', (code) => {
      if (code !== 0) {
        resolve({ ok: false, error: 'Mật khẩu chứng chỉ .p12 không đúng hoặc file .p12 hỏng (openssl: ' + err.trim().split('\n').pop() + ')' });
        return;
      }
      // Đọc ngày hết hạn từ chứng chỉ PEM xuất ra.
      const x509 = spawn(CONFIG.opensslPath, ['x509', '-noout', '-enddate', '-subject'],
        { stdio: ['pipe', 'pipe', 'pipe'] });
      let xout = '';
      x509.stdout.on('data', (d) => { xout += d; });
      x509.on('error', () => resolve({ ok: true }));
      x509.on('close', () => {
        const match = xout.match(/notAfter=(.+)/);
        if (match) {
          const exp = new Date(match[1]);
          jobLog(job, 'Chứng chỉ hết hạn: ' + exp.toISOString().slice(0, 10));
          if (exp < new Date()) {
            resolve({ ok: false, error: 'Chứng chỉ .p12 đã hết hạn ngày ' + exp.toISOString().slice(0, 10) });
            return;
          }
        }
        resolve({ ok: true });
      });
      x509.stdin.end(out);
    });
    proc.stdin.end(password + '\n');
  });
}
async function runSignJob(job, password) {
  job.status = 'running';
  const p12Path = path.join(job.dir, 'cert.p12');
  const provisionPath = path.join(job.dir, 'profile.mobileprovision');
  const inputPath = path.join(FILES_DIR, job.appId + '.ipa');
  const outputPath = path.join(job.dir, 'signed.ipa');
  try {
    if (!signingConfigured()) {
      throw new Error('Server chưa cấu hình ký lại: cần đặt ZSIGN_PATH và ZSIGN_ARGS_TEMPLATE (kiểm chứng flag bằng `zsign -h` trên bản build của bạn) rồi khởi động lại server.');
    }
    // Kiểm tra provisioning: hạn + khớp Bundle ID
    const provBuf = await fs.promises.readFile(provisionPath);
    let prov;
    try { prov = parseEmbeddedPlist(provBuf); }
    catch { throw new Error('File .mobileprovision không đọc được — hãy chắc chắn đó là provisioning profile thật từ Apple Developer'); }
    const { classifyProvision } = require('./lib/ipa');
    const provInfo = classifyProvision(prov);
    jobLog(job, 'Provisioning: ' + (provInfo.name || '(không tên)') + ' — ' + provInfo.type +
      ', hết hạn ' + (provInfo.expiresAt || '?').slice(0, 10));
    if (provInfo.expiresAt && new Date(provInfo.expiresAt) < new Date()) {
      throw new Error('Provisioning profile đã hết hạn ngày ' + provInfo.expiresAt.slice(0, 10));
    }
    const targetBundleId = job.bundleId || apps[job.appId].bundleId;
    const pattern = provInfo.bundleIdPattern;
    if (pattern && pattern !== '*' && !pattern.endsWith('.*') && pattern !== targetBundleId) {
      throw new Error('Bundle ID không khớp: app là ' + targetBundleId + ' nhưng provisioning chỉ cho phép ' + pattern +
        '. Hãy đổi Bundle ID của app thành ' + pattern + ' hoặc dùng provisioning khác.');
    }
    const p12Check = await checkP12(job, p12Path, password);
    if (!p12Check.ok) throw new Error(p12Check.error);

    const replacements = {
      '{p12}': p12Path, '{provision}': provisionPath, '{password}': password,
      '{input}': inputPath, '{output}': outputPath,
      '{bundleId}': job.bundleId || '', '{name}': job.name || '',
    };
    const args = [];
    for (const token of CONFIG.zsignArgsTemplate.split(/\s+/).filter(Boolean)) {
      let replaced = token;
      for (const [key, value] of Object.entries(replacements)) {
        replaced = replaced.split(key).join(value);
      }
      args.push(replaced);
    }
    if (args.some((a) => a === '')) {
      throw new Error('Template lệnh ký yêu cầu {bundleId}/{name} nhưng bạn chưa nhập giá trị tương ứng');
    }
    jobLog(job, 'Đang chạy công cụ ký (zsign)…');
    jobLog(job, 'Lưu ý: nếu template truyền mật khẩu qua tham số dòng lệnh, mật khẩu có thể bị nhìn thấy trong danh sách tiến trình trên server trong lúc ký — đây là giới hạn đã biết, xem README.');
    const exitCode = await new Promise((resolve, reject) => {
      const proc = spawn(CONFIG.zsignPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
      proc.stdout.on('data', (d) => jobLog(job, d.toString(), password));
      proc.stderr.on('data', (d) => jobLog(job, d.toString(), password));
      const timer = setTimeout(() => {
        proc.kill('SIGKILL');
        reject(new Error('Ký quá lâu (trên 10 phút), đã hủy'));
      }, 10 * 60000);
      proc.on('error', (e) => { clearTimeout(timer); reject(new Error('Không chạy được zsign tại ' + CONFIG.zsignPath + ': ' + e.message)); });
      proc.on('close', (code) => { clearTimeout(timer); resolve(code); });
    });
    if (exitCode !== 0) {
      throw new Error('Công cụ ký báo lỗi (mã thoát ' + exitCode + '). Xem log phía trên: thường do sai mật khẩu, chứng chỉ/provisioning không khớp nhau, hoặc template flag chưa đúng với bản zsign của bạn.');
    }
    const stat = await fs.promises.stat(outputPath).catch(() => null);
    if (!stat || stat.size === 0) throw new Error('Ký xong nhưng không thấy file IPA đầu ra');
    const record = await registerApp(outputPath, {
      originalName: (apps[job.appId] ? apps[job.appId].originalName : 'signed.ipa'),
      expiry: job.expiry, password: job.linkPassword,
    });
    job.resultAppId = record.id;
    job.status = 'done';
    jobLog(job, 'Ký thành công. Link cài đặt mới: ' + CONFIG.publicBaseUrl + '/i/' + record.id);
  } catch (err) {
    job.status = 'error';
    job.error = err.message;
    jobLog(job, 'Lỗi: ' + err.message, password);
  } finally {
    // Xóa chứng chỉ + mật khẩu ngay lập tức, dù thành công hay thất bại.
    await fs.promises.rm(job.dir, { recursive: true, force: true }).catch(() => {});
  }
}
async function handleSignRoutes(req, res, parts) {
  // POST /api/sign-jobs {appId, bundleId?, name?, expiry, linkPassword?}
  if (req.method === 'POST' && parts.length === 2) {
    const body = await readJson(req);
    if (!body.appId || !apps[body.appId] || isExpired(apps[body.appId])) {
      return sendError(res, 404, 'Không tìm thấy app cần ký (hãy tải IPA lên trước)');
    }
    const jobId = newId();
    const dir = path.join(TMP_DIR, 'sign-' + jobId);
    await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
    signJobs.set(jobId, {
      id: jobId, appId: body.appId, dir, status: 'waiting-files', log: [],
      bundleId: body.bundleId || null, name: body.name || null,
      expiry: expiryFromInput(body), linkPassword: body.linkPassword || null,
      resultAppId: null, error: null,
    });
    return sendJson(res, 201, { jobId, signingConfigured: signingConfigured() });
  }
  const job = signJobs.get(parts[2]);
  if (!job) return sendError(res, 404, 'Việc ký không tồn tại');
  // PUT /api/sign-jobs/:id/p12 | /provision
  if (req.method === 'PUT' && parts.length === 4 && (parts[3] === 'p12' || parts[3] === 'provision')) {
    const buf = await readBody(req, 4 * 1024 * 1024);
    if (!buf.length) return sendError(res, 400, 'File rỗng');
    const name = parts[3] === 'p12' ? 'cert.p12' : 'profile.mobileprovision';
    await fs.promises.writeFile(path.join(job.dir, name), buf, { mode: 0o600 });
    return sendJson(res, 200, { ok: true });
  }
  // POST /api/sign-jobs/:id/start {password}
  if (req.method === 'POST' && parts.length === 4 && parts[3] === 'start') {
    const body = await readJson(req);
    const hasP12 = fs.existsSync(path.join(job.dir, 'cert.p12'));
    const hasProv = fs.existsSync(path.join(job.dir, 'profile.mobileprovision'));
    if (!hasP12 || !hasProv) return sendError(res, 400, 'Chưa tải đủ file .p12 và .mobileprovision');
    if (job.status === 'running' || job.status === 'queued') {
      return sendError(res, 409, 'Việc ký này đang chạy rồi');
    }
    job.status = 'queued';
    jobLog(job, 'Đã xếp hàng ký…');
    const password = body.password || '';
    signQueue = signQueue.then(() => runSignJob(job, password)).catch(() => {});
    return sendJson(res, 202, { ok: true, status: job.status });
  }
  // GET /api/sign-jobs/:id
  if (req.method === 'GET' && parts.length === 3) {
    return sendJson(res, 200, {
      id: job.id, status: job.status, log: job.log, error: job.error,
      resultAppId: job.resultAppId,
      installUrl: job.resultAppId ? CONFIG.publicBaseUrl + '/i/' + job.resultAppId : null,
    });
  }
  return sendError(res, 404, 'Không tìm thấy API ký');
}

// ---------- Install pages / OTA ----------
function manifestPlist(record, token) {
  const qs = token ? '?t=' + encodeURIComponent(token) : '';
  const ipaUrl = CONFIG.publicBaseUrl + '/i/' + record.id + '/app.ipa' + qs;
  const iconUrl = CONFIG.publicBaseUrl + '/i/' + record.id + '/icon.png' + qs;
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>items</key>
  <array>
    <dict>
      <key>assets</key>
      <array>
        <dict>
          <key>kind</key><string>software-package</string>
          <key>url</key><string>${escapeXml(ipaUrl)}</string>
        </dict>
        <dict>
          <key>kind</key><string>display-image</string>
          <key>needs-shine</key><false/>
          <key>url</key><string>${escapeXml(iconUrl)}</string>
        </dict>
        <dict>
          <key>kind</key><string>full-size-image</string>
          <key>needs-shine</key><false/>
          <key>url</key><string>${escapeXml(iconUrl)}</string>
        </dict>
      </array>
      <key>metadata</key>
      <dict>
        <key>bundle-identifier</key><string>${escapeXml(record.bundleId)}</string>
        <key>bundle-version</key><string>${escapeXml(record.version)}</string>
        <key>kind</key><string>software</string>
        <key>title</key><string>${escapeXml(record.name)}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
`;
}
function installPageHtml(record, token) {
  const manifestUrl = CONFIG.publicBaseUrl + '/i/' + record.id + '/manifest.plist' +
    (token ? '?t=' + encodeURIComponent(token) : '');
  const itms = 'itms-services://?action=download-manifest&url=' + encodeURIComponent(manifestUrl);
  const pageUrl = CONFIG.publicBaseUrl + '/i/' + record.id;
  const warnings = (record.warnings || []).map((w) =>
    '<li>' + escapeHtml(w) + '</li>').join('');
  const certExpiry = record.provision && record.provision.expiresAt
    ? record.provision.expiresAt.slice(0, 10) : 'không rõ';
  return `<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cài đặt ${escapeHtml(record.name)} — Lẩu IPA</title>
<link rel="stylesheet" href="/style.css"></head>
<body><main class="card install-card">
${record.hasIcon ? '<img class="app-icon" src="/i/' + record.id + '/icon.png' + (token ? '?t=' + encodeURIComponent(token) : '') + '" alt="Icon">' : '<div class="app-icon placeholder">IPA</div>'}
<h1>${escapeHtml(record.name)}</h1>
<p class="muted">Phiên bản ${escapeHtml(record.version)}${record.build ? ' (build ' + escapeHtml(record.build) + ')' : ''} · ${formatBytes(record.size)}${record.minIos ? ' · iOS ' + escapeHtml(record.minIos) + '+' : ''}</p>
<p class="muted small">Bundle ID: <code>${escapeHtml(record.bundleId)}</code><br>
Chứng chỉ/provisioning hết hạn: ${escapeHtml(certExpiry)}${record.provision ? ' · ' + escapeHtml(record.provision.type) : ''}</p>
${warnings ? '<div class="warn"><strong>Lưu ý:</strong><ul>' + warnings + '</ul></div>' : ''}
<p id="not-ios" class="warn" hidden>Bạn không mở trang này bằng Safari trên iPhone/iPad. Hãy quét mã QR bằng iPhone, hoặc sao chép link rồi mở bằng Safari trên iPhone.</p>
<a class="btn primary big" id="install-btn" href="${escapeHtml(itms)}">Cài đặt</a>
<p class="muted small">Sau khi bấm Cài đặt, quay về màn hình chính để xem tiến trình. Nếu iPhone báo chưa tin cậy nhà phát triển: Cài đặt → Cài đặt chung → VPN &amp; Quản lý thiết bị → chọn chứng chỉ → Tin cậy.</p>
<div class="qr"><img src="/i/${record.id}/qr.svg" alt="Mã QR link cài đặt" width="180" height="180"></div>
<div class="row"><input readonly value="${escapeHtml(pageUrl)}" id="page-url"><button class="btn" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('page-url').value);this.textContent='Đã sao chép'">Sao chép link</button></div>
<p class="muted small"><a href="/">← Về trang chủ Lẩu IPA</a></p>
<script>
var ua=navigator.userAgent;
var isIos=/iPhone|iPad|iPod/.test(ua)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1);
if(!isIos){document.getElementById('not-ios').hidden=false;}
</script>
</main></body></html>`;
}
function passwordPageHtml(record, error) {
  return `<!DOCTYPE html>
<html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Link có mật khẩu — Lẩu IPA</title>
<link rel="stylesheet" href="/style.css"></head>
<body><main class="card">
<h1>${escapeHtml(record.name)}</h1>
<p>Link cài đặt này được bảo vệ bằng mật khẩu.</p>
${error ? '<p class="error">' + escapeHtml(error) + '</p>' : ''}
<form method="POST" action="/i/${record.id}/unlock">
<label>Mật khẩu <input type="password" name="password" required autocomplete="current-password"></label>
<button class="btn primary" type="submit">Mở link cài đặt</button>
</form></main></body></html>`;
}
function hasAccess(req, record, url) {
  if (!record.passwordHash) return true;
  if (verifyAccessToken(record.id, url.searchParams.get('t'))) return true;
  const cookie = req.headers.cookie || '';
  const match = cookie.match(new RegExp('lauipa_' + record.id + '=([^;]+)'));
  return match ? verifyAccessToken(record.id, decodeURIComponent(match[1])) : false;
}
async function handleInstallRoutes(req, res, parts, url) {
  const id = parts[1];
  const record = ID_RE.test(id) ? apps[id] : null;
  if (!record) {
    res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end('<h1>Không tìm thấy app</h1><p>Link không tồn tại hoặc đã bị xóa. <a href="/">Về trang chủ</a></p>');
  }
  if (isExpired(record)) {
    await deleteApp(id);
    res.writeHead(410, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end('<h1>Link đã hết hạn</h1><p>File IPA đã bị xóa khỏi server. <a href="/">Về trang chủ</a></p>');
  }
  // POST /i/:id/unlock
  if (req.method === 'POST' && parts[2] === 'unlock') {
    const body = (await readBody(req, 16384)).toString('utf8');
    const password = new URLSearchParams(body).get('password') || '';
    if (!verifyPassword(password, record.passwordHash)) {
      res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(passwordPageHtml(record, 'Mật khẩu không đúng, hãy thử lại.'));
    }
    const token = makeAccessToken(id, 3600);
    res.writeHead(303, {
      Location: '/i/' + id,
      'Set-Cookie': 'lauipa_' + id + '=' + encodeURIComponent(token) +
        '; Path=/i/' + id + '; Max-Age=3600; HttpOnly; SameSite=Lax' +
        (CONFIG.publicBaseUrl.startsWith('https://') ? '; Secure' : ''),
    });
    return res.end();
  }
  const access = hasAccess(req, record, url);
  // GET /i/:id — trang cài đặt
  if (req.method === 'GET' && parts.length === 2) {
    if (!access) {
      res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(passwordPageHtml(record));
    }
    // Token ngắn hạn nhúng vào manifest/IPA URL vì tiến trình cài đặt của
    // iOS không gửi cookie của Safari khi tải manifest và IPA.
    const token = record.passwordHash ? makeAccessToken(id, 3600) : null;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(installPageHtml(record, token));
  }
  if (!access) return sendError(res, 401, 'Link có mật khẩu — hãy mở trang cài đặt và nhập mật khẩu trước');
  const token = url.searchParams.get('t');
  if (req.method === 'GET' && parts[2] === 'manifest.plist') {
    const body = manifestPlist(record, record.passwordHash ? token : null);
    res.writeHead(200, {
      'Content-Type': 'text/x-plist; charset=utf-8',
      'Content-Length': Buffer.byteLength(body),
    });
    return res.end(body);
  }
  if (req.method === 'GET' && parts[2] === 'qr.svg') {
    const svg = qrSvg(CONFIG.publicBaseUrl + '/i/' + id);
    res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=3600' });
    return res.end(svg);
  }
  if (req.method === 'GET' && parts[2] === 'icon.png') {
    const iconPath = path.join(ICONS_DIR, id + '.png');
    if (!fs.existsSync(iconPath)) return sendError(res, 404, 'App không có icon');
    res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=3600' });
    return fs.createReadStream(iconPath).pipe(res);
  }
  if (req.method === 'GET' && parts[2] === 'app.ipa') {
    const filePath = path.join(FILES_DIR, id + '.ipa');
    const stat = await fs.promises.stat(filePath).catch(() => null);
    if (!stat) return sendError(res, 404, 'File IPA không còn trên server');
    const range = req.headers.range;
    const headers = {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': 'attachment; filename="' + id + '.ipa"',
      'Accept-Ranges': 'bytes',
    };
    if (range) {
      const match = range.match(/bytes=(\d*)-(\d*)/);
      if (match) {
        const start = match[1] ? parseInt(match[1], 10) : 0;
        const end = match[2] ? Math.min(parseInt(match[2], 10), stat.size - 1) : stat.size - 1;
        if (start > end || start >= stat.size) {
          res.writeHead(416, { 'Content-Range': 'bytes */' + stat.size });
          return res.end();
        }
        res.writeHead(206, {
          ...headers,
          'Content-Range': 'bytes ' + start + '-' + end + '/' + stat.size,
          'Content-Length': end - start + 1,
        });
        return fs.createReadStream(filePath, { start, end }).pipe(res);
      }
    }
    res.writeHead(200, { ...headers, 'Content-Length': stat.size });
    return fs.createReadStream(filePath).pipe(res);
  }
  return sendError(res, 404, 'Không tìm thấy trang');
}

// ---------- UDID ----------
function mobileconfigPlist(token) {
  const callback = CONFIG.publicBaseUrl + '/udid/callback/' + token;
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <dict>
    <key>URL</key><string>${escapeXml(callback)}</string>
    <key>DeviceAttributes</key>
    <array>
      <string>UDID</string>
      <string>PRODUCT</string>
      <string>VERSION</string>
      <string>SERIAL</string>
    </array>
  </dict>
  <key>PayloadOrganization</key><string>Lẩu IPA</string>
  <key>PayloadDisplayName</key><string>Lấy UDID — Lẩu IPA</string>
  <key>PayloadVersion</key><integer>1</integer>
  <key>PayloadUUID</key><string>${crypto.randomUUID()}</string>
  <key>PayloadIdentifier</key><string>lauipa.udid.${escapeXml(token)}</string>
  <key>PayloadDescription</key><string>Profile này chỉ gửi UDID của máy về server để đăng ký cài app Ad Hoc. Không cài đặt gì khác lên máy.</string>
  <key>PayloadType</key><string>Profile Service</string>
</dict>
</plist>
`;
}
async function handleUdidRoutes(req, res, parts, url) {
  // POST /api/udid/token
  if (req.method === 'POST' && parts[0] === 'api') {
    const token = newId() + newId();
    udidTokens[token] = { udid: null, createdAt: Date.now(), expiresAt: Date.now() + 3600000 };
    persistUdids();
    return sendJson(res, 201, {
      token,
      profileUrl: CONFIG.publicBaseUrl + '/udid/' + token + '.mobileconfig',
    });
  }
  // GET /api/udid/:token
  if (req.method === 'GET' && parts[0] === 'api' && parts[2]) {
    const entry = udidTokens[parts[2]];
    if (!entry || entry.expiresAt < Date.now()) return sendError(res, 404, 'Token UDID không tồn tại hoặc đã hết hạn');
    return sendJson(res, 200, entry);
  }
  // GET /udid/:token.mobileconfig
  if (req.method === 'GET' && parts[1] && parts[1].endsWith('.mobileconfig')) {
    const token = parts[1].slice(0, -'.mobileconfig'.length);
    if (!udidTokens[token] || udidTokens[token].expiresAt < Date.now()) {
      return sendError(res, 404, 'Token UDID không tồn tại hoặc đã hết hạn, hãy tạo lại');
    }
    const body = mobileconfigPlist(token);
    res.writeHead(200, {
      'Content-Type': 'application/x-apple-aspen-config; charset=utf-8',
      'Content-Disposition': 'attachment; filename="lau-ipa-udid.mobileconfig"',
      'Content-Length': Buffer.byteLength(body),
    });
    return res.end(body);
  }
  // POST /udid/callback/:token — iPhone gửi plist đã ký CMS chứa UDID
  if (req.method === 'POST' && parts[1] === 'callback' && parts[2]) {
    const token = parts[2];
    if (!udidTokens[token] || udidTokens[token].expiresAt < Date.now()) {
      return sendError(res, 404, 'Token UDID không tồn tại hoặc đã hết hạn');
    }
    const body = await readBody(req, 1024 * 1024);
    let parsed;
    try { parsed = parseEmbeddedPlist(body); }
    catch { return sendError(res, 400, 'Không đọc được dữ liệu UDID máy gửi về'); }
    if (!parsed.UDID) return sendError(res, 400, 'Dữ liệu máy gửi về không chứa UDID');
    udidTokens[token] = {
      ...udidTokens[token],
      udid: String(parsed.UDID),
      product: parsed.PRODUCT ? String(parsed.PRODUCT) : null,
      version: parsed.VERSION ? String(parsed.VERSION) : null,
      serial: parsed.SERIAL ? String(parsed.SERIAL) : null,
      receivedAt: Date.now(),
    };
    persistUdids();
    res.writeHead(301, { Location: CONFIG.publicBaseUrl + '/udid/done/' + token });
    return res.end();
  }
  // GET /udid/done/:token
  if (req.method === 'GET' && parts[1] === 'done' && parts[2]) {
    const entry = udidTokens[parts[2]];
    const udid = entry && entry.udid ? entry.udid : null;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(`<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UDID của máy — Lẩu IPA</title><link rel="stylesheet" href="/style.css"></head>
<body><main class="card"><h1>UDID của máy</h1>
${udid ? '<p><code id="udid">' + escapeHtml(udid) + '</code></p>' +
  '<button class="btn primary" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById(\'udid\').textContent);this.textContent=\'Đã sao chép\'">Sao chép UDID</button>' +
  '<p class="muted">Gửi UDID này cho người cấp chứng chỉ để đăng ký máy vào provisioning Ad Hoc.</p>'
  : '<p>Chưa nhận được UDID. Hãy cài profile rồi quay lại trang này.</p>'}
<p><a href="/">← Về trang chủ</a></p></main></body></html>`);
  }
  return sendError(res, 404, 'Không tìm thấy trang UDID');
}

// ---------- Admin ----------
function isAdmin(req) {
  if (!CONFIG.adminToken) return false;
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  return token.length === CONFIG.adminToken.length &&
    crypto.timingSafeEqual(Buffer.from(token), Buffer.from(CONFIG.adminToken));
}
async function handleAdminRoutes(req, res, parts) {
  if (!CONFIG.adminToken) return sendError(res, 503, 'Trang quản trị đang tắt: hãy đặt biến môi trường ADMIN_TOKEN');
  if (!isAdmin(req)) return sendError(res, 401, 'Token quản trị không đúng');
  if (req.method === 'GET' && parts[2] === 'apps') {
    return sendJson(res, 200, { apps: Object.values(apps).map(publicApp) });
  }
  if (req.method === 'DELETE' && parts[2] === 'apps' && parts[3]) {
    const ok = await deleteApp(parts[3]);
    return ok ? sendJson(res, 200, { ok: true }) : sendError(res, 404, 'Không tìm thấy app');
  }
  if (req.method === 'GET' && parts[2] === 'storage') {
    let total = 0;
    for (const record of Object.values(apps)) total += record.size || 0;
    return sendJson(res, 200, {
      appCount: Object.keys(apps).length,
      totalBytes: total,
      totalHuman: formatBytes(total),
      dataDir: CONFIG.dataDir,
    });
  }
  return sendError(res, 404, 'Không tìm thấy API quản trị');
}

// ---------- Static UI ----------
const PUBLIC_DIR = path.join(__dirname, 'public');
const STATIC_TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8' };
function serveStatic(res, fileName) {
  const filePath = path.join(PUBLIC_DIR, fileName);
  if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath)) {
    return sendError(res, 404, 'Không tìm thấy trang');
  }
  res.writeHead(200, {
    'Content-Type': STATIC_TYPES[path.extname(filePath)] || 'application/octet-stream',
    'X-Content-Type-Options': 'nosniff',
  });
  fs.createReadStream(filePath).pipe(res);
}

// ---------- Router ----------
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    const parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');

    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      return serveStatic(res, 'index.html');
    }
    if (req.method === 'GET' && url.pathname === '/style.css') return serveStatic(res, 'style.css');
    if (req.method === 'GET' && url.pathname === '/app.js') return serveStatic(res, 'app.js');
    if (req.method === 'GET' && url.pathname === '/admin') return serveStatic(res, 'admin.html');
    if (req.method === 'GET' && url.pathname === '/healthz') {
      return sendJson(res, 200, { ok: true, apps: Object.keys(apps).length });
    }
    if (req.method === 'GET' && url.pathname === '/api/config') {
      return sendJson(res, 200, {
        maxIpaBytes: CONFIG.maxIpaBytes,
        maxIpaHuman: formatBytes(CONFIG.maxIpaBytes),
        chunkBytes: CONFIG.chunkBytes,
        publicBaseUrl: CONFIG.publicBaseUrl,
        httpsReady: CONFIG.publicBaseUrl.startsWith('https://'),
        signingConfigured: signingConfigured(),
      });
    }
    if (parts[0] === 'api' && parts[1] === 'uploads') return await handleUploadRoutes(req, res, parts);
    if (req.method === 'POST' && url.pathname === '/api/fetch-url') {
      if (rateLimited(clientIp(req))) return sendError(res, 429, 'Bạn tải lên quá nhiều lần trong 1 giờ, hãy thử lại sau');
      const body = await readJson(req);
      if (!body.url) return sendError(res, 400, 'Thiếu link IPA');
      const tmpPath = path.join(TMP_DIR, 'fetch-' + newId() + '.ipa');
      try {
        await fetchIpaUrl(body.url, tmpPath);
        const record = await registerApp(tmpPath, {
          originalName: path.basename(new URL(body.url).pathname) || 'app.ipa',
          expiry: expiryFromInput(body), password: body.password || null,
        });
        return sendJson(res, 201, { app: publicApp(record) });
      } catch (err) {
        await fs.promises.rm(tmpPath, { force: true });
        return sendError(res, 422, err.message);
      }
    }
    if (parts[0] === 'api' && parts[1] === 'sign-jobs') return await handleSignRoutes(req, res, parts);
    if (parts[0] === 'api' && parts[1] === 'udid') return await handleUdidRoutes(req, res, parts, url);
    if (parts[0] === 'udid') return await handleUdidRoutes(req, res, parts, url);
    if (parts[0] === 'api' && parts[1] === 'admin') return await handleAdminRoutes(req, res, parts);
    if (parts[0] === 'i' && parts[1]) return await handleInstallRoutes(req, res, parts, url);
    return sendError(res, 404, 'Không tìm thấy trang');
  } catch (err) {
    console.error('[Lẩu IPA] Lỗi:', err);
    if (!res.headersSent) sendError(res, err.status || 500, err.message || 'Lỗi máy chủ');
    else res.end();
  }
});

cleanupExpired().catch(() => {});
setInterval(() => cleanupExpired().catch(() => {}), 3600000).unref();

if (require.main === module) {
  server.listen(CONFIG.port, CONFIG.host, () => {
    console.log('[Lẩu IPA] Đang chạy tại http://' + CONFIG.host + ':' + CONFIG.port);
    console.log('[Lẩu IPA] PUBLIC_BASE_URL = ' + CONFIG.publicBaseUrl);
    console.log('[Lẩu IPA] Ký lại bằng zsign: ' + (signingConfigured()
      ? 'đã cấu hình (' + CONFIG.zsignPath + ')'
      : 'CHƯA cấu hình (thiếu ZSIGN_PATH/ZSIGN_ARGS_TEMPLATE) — tính năng ký đang tắt'));
  });
}
module.exports = { server, CONFIG };
