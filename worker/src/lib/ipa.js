/* Phân tích IPA qua range reader (trình duyệt: File.slice; Worker: R2
   range get; test: bộ nhớ): metadata Info.plist, tóm tắt
   embedded.mobileprovision, icon, kiến trúc Mach-O của file thực thi.
   Port từ server/lib/ipa.js; lỗi đều là câu tiếng Việt cụ thể. */
import { listZipEntries, extractZipEntry, extractZipEntryPrefix } from './zip.js';
import { parsePlist, parseEmbeddedPlist } from './plist.js';
import { normalizeIcon } from './png.js';

const IPA_MAX_PLIST = 8 * 1024 * 1024;
const IPA_MAX_PROVISION = 8 * 1024 * 1024;
const IPA_MAX_ICON = 16 * 1024 * 1024;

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
    teamId: Array.isArray(prov.TeamIdentifier) ? prov.TeamIdentifier[0]
      : (prov.TeamIdentifier || null),
    type,
    createdAt: prov.CreationDate instanceof Date ? prov.CreationDate.toISOString() : null,
    expiresAt: prov.ExpirationDate instanceof Date ? prov.ExpirationDate.toISOString() : null,
    provisionedDevices: Array.isArray(prov.ProvisionedDevices)
      ? prov.ProvisionedDevices.length : 0,
    provisionsAllDevices: !!prov.ProvisionsAllDevices,
    applicationIdentifier: appId || null,
    bundleIdPattern: dot !== -1 ? appId.slice(dot + 1) : null,
    getTaskAllow: !!entitlements['get-task-allow'],
  };
}

function provisionWarnings(provInfo, bundleId) {
  const warnings = [];
  if (!provInfo) {
    warnings.push('Không tìm thấy embedded.mobileprovision — IPA có thể chưa ký ' +
      'hoặc đã bị gỡ chữ ký, iPhone sẽ không cài trực tiếp từ Safari được.');
    return warnings;
  }
  if (provInfo.expiresAt) {
    const exp = new Date(provInfo.expiresAt);
    const days = Math.floor((exp - Date.now()) / 86400000);
    if (days < 0) {
      warnings.push('Provisioning profile đã hết hạn ngày ' +
        exp.toISOString().slice(0, 10) + ' — iPhone sẽ từ chối cài/mở app.');
    } else if (days <= 7) {
      warnings.push('Provisioning profile sắp hết hạn sau ' + days +
        ' ngày (' + exp.toISOString().slice(0, 10) + ').');
    }
  }
  if (provInfo.type === 'App Store / Distribution') {
    warnings.push('Provisioning dạng App Store/Distribution không cài OTA trực ' +
      'tiếp được; cần chứng chỉ Enterprise hoặc Ad Hoc có đăng ký UDID của máy.');
  }
  if (provInfo.type === 'Ad Hoc' || provInfo.type === 'Development') {
    warnings.push('Provisioning ' + provInfo.type + ' chỉ cài được trên ' +
      provInfo.provisionedDevices + ' thiết bị đã đăng ký UDID trong profile.');
  }
  if (bundleId && provInfo.bundleIdPattern && provInfo.bundleIdPattern !== '*' &&
      !provInfo.bundleIdPattern.endsWith('.*') &&
      provInfo.bundleIdPattern !== bundleId) {
    warnings.push('Bundle ID của app (' + bundleId + ') không khớp provisioning (' +
      provInfo.bundleIdPattern + ') — cài đặt có thể thất bại.');
  }
  return warnings;
}

/* Kiến trúc từ header Mach-O (chỉ cần vài chục byte đầu file thực thi). */
function machOArchitectures(head) {
  if (!head || head.length < 8) return [];
  const view = new DataView(head.buffer, head.byteOffset, head.byteLength);
  const nameOf = (cpuType, cpuSubtype) => {
    if (cpuType === 0x0100000c) return (cpuSubtype & 0xff) === 2 ? 'arm64e' : 'arm64';
    if (cpuType === 0x01000007) return 'x86_64';
    if (cpuType === 12) return 'arm';
    if (cpuType === 7) return 'i386';
    return null;
  };
  const magicBE = view.getUint32(0, false);
  const archs = [];
  if (magicBE === 0xcafebabe || magicBE === 0xcafebabf) {
    // Fat binary: nfat_arch + từng fat_arch (cputype, cpusubtype, ...) big-endian
    const count = Math.min(view.getUint32(4, false), 16);
    const entrySize = magicBE === 0xcafebabf ? 32 : 20;
    for (let i = 0; i < count; i++) {
      const p = 8 + i * entrySize;
      if (p + 8 > head.length) break;
      const name = nameOf(view.getUint32(p, false), view.getUint32(p + 4, false));
      if (name && !archs.includes(name)) archs.push(name);
    }
    return archs;
  }
  // Mach-O mỏng: magic theo endian của file
  const magicLE = view.getUint32(0, true);
  let little = null;
  if (magicLE === 0xfeedfacf || magicLE === 0xfeedface) little = true;
  else if (magicBE === 0xfeedfacf || magicBE === 0xfeedface) little = false;
  if (little === null) return [];
  const name = nameOf(view.getUint32(4, little), view.getUint32(8, little));
  return name ? [name] : [];
}

/** Phân tích IPA. reader(offset, length) -> Promise<Uint8Array>.
    Trả {name, bundleId, version, build, minIos, appDir, entryCount,
    provision, provisionError, warnings, icon (Uint8Array|null), architectures} */
async function analyzeIpa(reader, totalSize) {
  const entries = await listZipEntries(reader, totalSize);
  const byName = new Map(entries.map((e) => [e.name, e]));
  const infoEntry = entries.find((e) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(e.name));
  if (!infoEntry) {
    throw new Error('File không phải IPA hợp lệ: không tìm thấy ' +
      'Payload/<TênApp>.app/Info.plist bên trong');
  }
  const appDir = infoEntry.name.slice(0, -'Info.plist'.length);
  let info;
  try {
    info = parsePlist(await extractZipEntry(reader, infoEntry, IPA_MAX_PLIST));
  } catch (err) {
    throw new Error('Không đọc được Info.plist của app: ' + err.message);
  }
  const bundleId = info.CFBundleIdentifier || null;
  if (!bundleId) throw new Error('Info.plist thiếu CFBundleIdentifier — IPA không hợp lệ');
  const name = info.CFBundleDisplayName || info.CFBundleName ||
    appDir.split('/')[1].replace(/\.app$/, '');

  let provision = null;
  let provisionError = null;
  const provEntry = byName.get(appDir + 'embedded.mobileprovision');
  if (provEntry) {
    try {
      provision = classifyProvision(parseEmbeddedPlist(
        await extractZipEntry(reader, provEntry, IPA_MAX_PROVISION)));
    } catch (err) {
      provisionError = 'Không đọc được embedded.mobileprovision: ' + err.message;
    }
  }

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
    'AppIcon83.5x83.5@2x~ipad.png', 'Icon-60@2x.png', 'Icon.png', 'icon.png');
  let icon = null;
  for (const candidate of iconCandidates) {
    const entry = byName.get(appDir + candidate);
    if (entry && entry.size <= IPA_MAX_ICON) {
      try {
        icon = await normalizeIcon(
          await extractZipEntry(reader, entry, IPA_MAX_ICON));
      } catch { icon = null; }
      if (icon) break;
    }
  }

  let architectures = [];
  const execName = info.CFBundleExecutable;
  if (execName && byName.has(appDir + execName)) {
    try {
      const head = await extractZipEntryPrefix(
        reader, byName.get(appDir + execName), 512);
      architectures = machOArchitectures(head);
    } catch { architectures = []; }
  }

  return {
    name: String(name),
    bundleId: String(bundleId),
    version: String(info.CFBundleShortVersionString || info.CFBundleVersion || '0'),
    build: info.CFBundleVersion ? String(info.CFBundleVersion) : null,
    minIos: info.MinimumOSVersion ? String(info.MinimumOSVersion) : null,
    appDir,
    entryCount: entries.length,
    provision,
    provisionError,
    warnings: provisionWarnings(provision, bundleId),
    icon,
    architectures,
  };
}

export { analyzeIpa, classifyProvision, provisionWarnings, machOArchitectures,
  IPA_MAX_PLIST, IPA_MAX_PROVISION, IPA_MAX_ICON };
