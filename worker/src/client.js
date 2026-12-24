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

export { appJsSource };
