'use strict';
/* IPA analysis: Info.plist metadata, embedded.mobileprovision summary,
   icon extraction. All errors are specific Vietnamese messages. */
const { listEntries, extractEntry } = require('./zip');
const { parsePlist, parseEmbeddedPlist } = require('./plist');
const { normalizeIcon } = require('./png');

const MAX_PLIST = 8 * 1024 * 1024;
const MAX_PROVISION = 8 * 1024 * 1024;
const MAX_ICON = 16 * 1024 * 1024;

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
    teamId: Array.isArray(prov.TeamIdentifier) ? prov.TeamIdentifier[0] : (prov.TeamIdentifier || null),
    type,
    createdAt: prov.CreationDate instanceof Date ? prov.CreationDate.toISOString() : null,
    expiresAt: prov.ExpirationDate instanceof Date ? prov.ExpirationDate.toISOString() : null,
    provisionedDevices: Array.isArray(prov.ProvisionedDevices) ? prov.ProvisionedDevices.length : 0,
    provisionsAllDevices: !!prov.ProvisionsAllDevices,
    applicationIdentifier: appId || null,
    bundleIdPattern: dot !== -1 ? appId.slice(dot + 1) : null,
    getTaskAllow: !!entitlements['get-task-allow'],
  };
}

function provisionWarnings(provInfo, bundleId) {
  const warnings = [];
  if (!provInfo) {
    warnings.push('Không tìm thấy embedded.mobileprovision — IPA có thể chưa ký hoặc đã bị gỡ chữ ký, iPhone sẽ không cài trực tiếp từ Safari được.');
    return warnings;
  }
  if (provInfo.expiresAt) {
    const exp = new Date(provInfo.expiresAt);
    const days = Math.floor((exp - Date.now()) / 86400000);
    if (days < 0) warnings.push('Provisioning profile đã hết hạn ngày ' + exp.toISOString().slice(0, 10) + ' — iPhone sẽ từ chối cài/mở app.');
    else if (days <= 7) warnings.push('Provisioning profile sắp hết hạn sau ' + days + ' ngày (' + exp.toISOString().slice(0, 10) + ').');
  }
  if (provInfo.type === 'App Store / Distribution') {
    warnings.push('Provisioning dạng App Store/Distribution không cài OTA trực tiếp được; cần chứng chỉ Enterprise hoặc Ad Hoc có đăng ký UDID của máy.');
  }
  if (provInfo.type === 'Ad Hoc' || provInfo.type === 'Development') {
    warnings.push('Provisioning ' + provInfo.type + ' chỉ cài được trên ' + provInfo.provisionedDevices + ' thiết bị đã đăng ký UDID trong profile.');
  }
  if (bundleId && provInfo.bundleIdPattern && provInfo.bundleIdPattern !== '*' &&
      !provInfo.bundleIdPattern.endsWith('.*') && provInfo.bundleIdPattern !== bundleId) {
    warnings.push('Bundle ID của app (' + bundleId + ') không khớp provisioning (' + provInfo.bundleIdPattern + ') — cài đặt có thể thất bại.');
  }
  return warnings;
}

async function analyzeIpa(filePath) {
  const entries = await listEntries(filePath);
  const byName = new Map(entries.map((e) => [e.name, e]));
  const infoEntry = entries.find((e) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(e.name));
  if (!infoEntry) {
    throw new Error('File không phải IPA hợp lệ: không tìm thấy Payload/<TênApp>.app/Info.plist bên trong');
  }
  const appDir = infoEntry.name.slice(0, -'Info.plist'.length); // Payload/X.app/
  let info;
  try {
    info = parsePlist(await extractEntry(filePath, infoEntry, MAX_PLIST));
  } catch (err) {
    throw new Error('Không đọc được Info.plist của app: ' + err.message);
  }
  const bundleId = info.CFBundleIdentifier || null;
  if (!bundleId) throw new Error('Info.plist thiếu CFBundleIdentifier — IPA không hợp lệ');
  const name = info.CFBundleDisplayName || info.CFBundleName || appDir.split('/')[1].replace(/\.app$/, '');

  let provision = null;
  const provEntry = byName.get(appDir + 'embedded.mobileprovision');
  if (provEntry) {
    try {
      provision = classifyProvision(parseEmbeddedPlist(await extractEntry(filePath, provEntry, MAX_PROVISION)));
    } catch (err) {
      provision = { error: 'Không đọc được embedded.mobileprovision: ' + err.message };
    }
  }

  // Icon: declared names first, then common fallbacks.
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
    'AppIcon83.5x83.5@2x~ipad.png', 'Icon-60@2x.png', 'Icon.png', 'icon.png'
  );
  let icon = null;
  for (const candidate of iconCandidates) {
    const entry = byName.get(appDir + candidate);
    if (entry && entry.size <= MAX_ICON) {
      try {
        icon = normalizeIcon(await extractEntry(filePath, entry, MAX_ICON));
      } catch { icon = null; }
      if (icon) break;
    }
  }

  const architectures = [];
  const execName = info.CFBundleExecutable;
  if (execName && byName.has(appDir + execName)) architectures.push('có file thực thi: ' + execName);

  return {
    name: String(name),
    bundleId: String(bundleId),
    version: String(info.CFBundleShortVersionString || info.CFBundleVersion || '0'),
    build: info.CFBundleVersion ? String(info.CFBundleVersion) : null,
    minIos: info.MinimumOSVersion ? String(info.MinimumOSVersion) : null,
    appDir,
    entryCount: entries.length,
    provision: provision && !provision.error ? provision : null,
    provisionError: provision && provision.error ? provision.error : null,
    warnings: provisionWarnings(provision && !provision.error ? provision : null, bundleId),
    icon,
    architectures,
  };
}

module.exports = { analyzeIpa, classifyProvision, provisionWarnings };
