/* Lưu IPA trên MediaFire (không cần R2, không cần tài khoản/chứng chỉ
   MediaFire trong code): người dùng tự tải .ipa lên tài khoản MediaFire của
   họ, đặt công khai rồi dán link file vào web. Worker phân tích link, lấy
   link tải trực tiếp từ trang file công khai của MediaFire tại thời điểm
   yêu cầu (link trực tiếp có thể hết hạn nên không lưu lâu), phân tích IPA
   bằng range read và proxy file cho iOS qua manifest.
   Tải file LÊN MediaFire qua web này KHÔNG được triển khai: việc đó cần
   thông tin đăng nhập/API của tài khoản MediaFire đặt làm secret của
   Worker, hiện không có và không được xin qua chat. */
import { analyzeIpa } from './ipa.js';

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

export {
  mediaFireError, parseMediaFireUrl, extractMediaFireDirectLink, classifyMediaFirePage,
  validateMediaFireDirectUrl, isMediaFireDirectHost,
  resolveMediaFireDirect, fetchMediaFireDirect, analyzeMediaFireIpa,
  MEDIAFIRE_QUICKKEY_RE, MEDIAFIRE_UA,
};
