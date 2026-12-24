'use strict';
const $ = (id) => document.getElementById(id);
let config = { chunkBytes: 4 * 1024 * 1024, maxIpaBytes: 2 * 1024 * 1024 * 1024 };
let abortController = null;
let currentUploadId = null;

function formatBytes(n) {
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toFixed(1) + ' ' + units[i];
}
function escapeHtml(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
async function api(path, options) {
  const res = await fetch(path, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ('Lỗi HTTP ' + res.status));
  return data;
}
function showError(message) {
  const el = $('upload-error');
  el.textContent = message;
  el.hidden = !message;
}
function renderResult(app) {
  const warnings = (app.warnings || []).map((w) => '<li>' + escapeHtml(w) + '</li>').join('');
  $('result').hidden = false;
  $('result').innerHTML =
    '<div class="result-box">' +
    (app.hasIcon ? '<img class="app-icon" src="/i/' + app.id + '/icon.png" alt="">' : '') +
    '<div><h3>' + escapeHtml(app.name) + ' <span class="muted">v' + escapeHtml(app.version) + '</span></h3>' +
    '<p class="muted small">Bundle ID: <code>' + escapeHtml(app.bundleId) + '</code> · ' + formatBytes(app.size) +
    (app.minIos ? ' · iOS ' + escapeHtml(app.minIos) + '+' : '') +
    (app.provision ? '<br>Provisioning: ' + escapeHtml(app.provision.type) +
      ', hết hạn ' + escapeHtml((app.provision.expiresAt || '').slice(0, 10)) : '') +
    '</p>' +
    (warnings ? '<div class="warn"><strong>Lưu ý:</strong><ul>' + warnings + '</ul></div>' : '') +
    '<div class="row"><input readonly value="' + escapeHtml(app.installUrl) + '" id="install-url">' +
    '<button class="btn" id="copy-btn">Sao chép link</button>' +
    '<a class="btn primary" href="' + escapeHtml(app.installUrl) + '">Mở trang cài đặt</a></div>' +
    '<div class="qr"><img src="/i/' + app.id + '/qr.svg" alt="Mã QR" width="160" height="160">' +
    '<p class="muted small">Quét bằng iPhone để cài</p></div>' +
    '<p class="muted small">Mã app (để ký lại nếu cần): <code>' + app.id + '</code></p>' +
    '</div></div>';
  $('copy-btn').onclick = () => {
    navigator.clipboard && navigator.clipboard.writeText(app.installUrl);
    $('copy-btn').textContent = 'Đã sao chép';
  };
  $('sign-app-id').value = app.id;
}

async function uploadFile(file) {
  showError('');
  $('result').hidden = true;
  if (!/\.ipa$/i.test(file.name)) { showError('Chỉ chấp nhận file .ipa'); return; }
  if (file.size > config.maxIpaBytes) {
    showError('File vượt giới hạn ' + formatBytes(config.maxIpaBytes));
    return;
  }
  abortController = new AbortController();
  $('progress-wrap').hidden = false;
  try {
    const created = await api('/api/uploads', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filename: file.name, size: file.size,
        expiry: $('expiry').value,
        password: $('link-password').value || undefined,
      }),
      signal: abortController.signal,
    });
    currentUploadId = created.uploadId;
    const chunkSize = created.chunkSize;
    const chunkCount = created.chunkCount;
    // Hỏi server phần nào đã nhận để tải tiếp nếu bị ngắt giữa chừng.
    let received = new Set();
    try {
      const status = await api('/api/uploads/' + currentUploadId);
      received = new Set(status.received);
    } catch { /* phiên mới */ }
    let sentBytes = received.size * chunkSize;
    const started = Date.now();
    for (let i = 0; i < chunkCount; i++) {
      if (received.has(i)) continue;
      const chunk = file.slice(i * chunkSize, Math.min(file.size, (i + 1) * chunkSize));
      await api('/api/uploads/' + currentUploadId + '/chunks/' + i, {
        method: 'PUT', body: chunk, signal: abortController.signal,
      });
      sentBytes += chunk.size;
      const percent = Math.min(100, Math.round((sentBytes / file.size) * 100));
      const seconds = (Date.now() - started) / 1000;
      const speed = seconds > 0 ? sentBytes / seconds : 0;
      $('progress-bar').style.width = percent + '%';
      $('progress-text').textContent = percent + '% · ' + formatBytes(sentBytes) + ' / ' +
        formatBytes(file.size) + (speed ? ' · ' + formatBytes(speed) + '/giây' : '');
    }
    $('progress-text').textContent = 'Đang phân tích file IPA…';
    const done = await api('/api/uploads/' + currentUploadId + '/complete', { method: 'POST' });
    renderResult(done.app);
  } catch (err) {
    if (err.name !== 'AbortError') showError(err.message);
  } finally {
    $('progress-wrap').hidden = true;
    $('progress-bar').style.width = '0';
    currentUploadId = null;
  }
}

$('cancel-upload').onclick = async () => {
  if (abortController) abortController.abort();
  if (currentUploadId) {
    fetch('/api/uploads/' + currentUploadId, { method: 'DELETE' }).catch(() => {});
  }
  showError('Đã hủy tải lên.');
};
const dropzone = $('dropzone');
dropzone.onclick = () => $('file-input').click();
$('file-input').onchange = (e) => { if (e.target.files[0]) uploadFile(e.target.files[0]); };
['dragover', 'dragenter'].forEach((ev) => dropzone.addEventListener(ev, (e) => {
  e.preventDefault(); dropzone.classList.add('drag');
}));
['dragleave', 'drop'].forEach((ev) => dropzone.addEventListener(ev, (e) => {
  e.preventDefault(); dropzone.classList.remove('drag');
}));
dropzone.addEventListener('drop', (e) => {
  const file = e.dataTransfer.files[0];
  if (file) uploadFile(file);
});
$('url-form').onsubmit = async (e) => {
  e.preventDefault();
  showError('');
  $('progress-wrap').hidden = false;
  $('progress-text').textContent = 'Server đang tải IPA từ link…';
  try {
    const done = await api('/api/fetch-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: $('ipa-url').value.trim(),
        expiry: $('expiry').value,
        password: $('link-password').value || undefined,
      }),
    });
    renderResult(done.app);
  } catch (err) {
    showError(err.message);
  } finally {
    $('progress-wrap').hidden = true;
  }
};

// ---- Ký lại ----
$('sign-form').onsubmit = async (e) => {
  e.preventDefault();
  const logEl = $('sign-log');
  logEl.hidden = false;
  logEl.textContent = 'Đang chuẩn bị…';
  $('sign-result').innerHTML = '';
  try {
    const created = await api('/api/sign-jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        appId: $('sign-app-id').value.trim(),
        name: $('sign-name').value.trim() || undefined,
        bundleId: $('sign-bundle').value.trim() || undefined,
        expiry: $('expiry').value,
      }),
    });
    const jobId = created.jobId;
    await api('/api/sign-jobs/' + jobId + '/p12', {
      method: 'PUT', body: $('sign-p12').files[0],
    });
    await api('/api/sign-jobs/' + jobId + '/provision', {
      method: 'PUT', body: $('sign-provision').files[0],
    });
    await api('/api/sign-jobs/' + jobId + '/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: $('sign-password').value }),
    });
    $('sign-password').value = '';
    const poll = async () => {
      const job = await api('/api/sign-jobs/' + jobId);
      logEl.textContent = job.log.join('\n');
      logEl.scrollTop = logEl.scrollHeight;
      if (job.status === 'done') {
        $('sign-result').innerHTML = '<p>✅ Ký thành công. Link cài đặt mới: ' +
          '<a href="' + escapeHtml(job.installUrl) + '">' + escapeHtml(job.installUrl) + '</a></p>';
      } else if (job.status === 'error') {
        $('sign-result').innerHTML = '<p class="error">❌ ' + escapeHtml(job.error || 'Ký thất bại') + '</p>';
      } else {
        setTimeout(poll, 1000);
      }
    };
    poll();
  } catch (err) {
    logEl.textContent = 'Lỗi: ' + err.message;
  }
};

// ---- UDID ----
$('udid-btn').onclick = async () => {
  try {
    const data = await api('/api/udid/token', { method: 'POST' });
    $('udid-result').innerHTML =
      '<p>Mở link này bằng <strong>Safari trên iPhone</strong> rồi cài profile:</p>' +
      '<div class="row"><input readonly value="' + escapeHtml(data.profileUrl) + '">' +
      '<a class="btn primary" href="' + escapeHtml(data.profileUrl) + '">Tải profile lấy UDID</a></div>' +
      '<p class="muted small" id="udid-wait">Đang chờ máy gửi UDID về… (link hết hạn sau 1 giờ)</p>';
    const poll = async () => {
      try {
        const entry = await api('/api/udid/' + data.token);
        if (entry.udid) {
          $('udid-wait').innerHTML = 'UDID của máy: <code>' + escapeHtml(entry.udid) + '</code>';
          return;
        }
      } catch { return; }
      setTimeout(poll, 2000);
    };
    poll();
  } catch (err) {
    $('udid-result').innerHTML = '<p class="error">' + escapeHtml(err.message) + '</p>';
  }
};

// ---- Khởi tạo ----
api('/api/config').then((c) => {
  config = c;
  $('max-size').textContent = 'Tối đa ' + c.maxIpaHuman + ' mỗi file · tải theo từng phần, rớt mạng tải tiếp được';
  if (!c.httpsReady) {
    $('https-warning').hidden = false;
    $('base-url').textContent = c.publicBaseUrl;
  }
  $('signing-status').textContent = c.signingConfigured
    ? 'Server đã cấu hình công cụ ký.'
    : '⚠️ Server chưa cấu hình công cụ ký (ZSIGN_PATH/ZSIGN_ARGS_TEMPLATE) — mục này sẽ báo lỗi cho tới khi quản trị viên cấu hình.';
}).catch(() => {});
