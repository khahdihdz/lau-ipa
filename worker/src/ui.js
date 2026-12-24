/* Giao diện Lẩu IPA (tiếng Việt, mobile-first, không CDN ngoài).
   /core.js được ghép từ chính các hàm lib mà Worker dùng ở phía server,
   nên phân tích IPA trong trình duyệt và trên R2 dùng chung một lõi. */
import {
  escapeHtml, escapeXml, formatBytes, bytesToBase64, base64ToBytes,
  inflateRawBytes, deflateZlibBytes, buildManifestPlist, buildItmsLink,
  buildMobileconfig, randomId,
} from './lib/util.js';
import {
  parsePlist, parseXmlPlist, parseBinaryPlist, parseEmbeddedPlist,
  decodeXmlEntities,
} from './lib/plist.js';
import {
  listZipEntries, extractZipEntry, extractZipEntryPrefix, isUnsafePath,
  ZIP_MAX_ENTRIES, ZIP_MAX_CENTRAL_DIR, ZIP_MAX_TOTAL_UNCOMPRESSED, ZIP_MAX_RATIO,
  zipU16, zipU32, zipU64, zipReadExact, zipEntryDataOffset,
} from './lib/zip.js';
import {
  isPng, isCgBI, convertCgBI, normalizeIcon, crc32Bytes, concatBytes,
  PNG_CRC_TABLE, pngChunk,
} from './lib/png.js';
import {
  analyzeIpa, classifyProvision, provisionWarnings, machOArchitectures,
  IPA_MAX_PLIST, IPA_MAX_PROVISION, IPA_MAX_ICON,
} from './lib/ipa.js';
import {
  encodeMatrix, qrSvg, EC_TABLE_M, ALIGNMENT, REMAINDER_BITS, GF_EXP, GF_LOG,
  gfMul, rsGenerator, rsRemainder, dataCapacity, encodeDataCodewords,
  interleaveWithEc, formatBits, versionBits,
} from './lib/qr.js';
import {
  mediaFireError, parseMediaFireUrl, MEDIAFIRE_QUICKKEY_RE,
} from './lib/mediafire.js';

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

export {
  coreJsSource, homeHtml, installPageHtml, genericInstallPageHtml,
  mediaFireFallbackHtml, passwordPageHtml, udidDoneHtml,
  adminHtml, pageShell,
};
