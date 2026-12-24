/* Ghép src/ thành một file ES module duy nhất dist/worker.js để deploy
   trực tiếp qua Cloudflare API (không cần wrangler, không thêm dependency).
   Các module src chỉ dùng import/export ở dạng danh sách cuối file nên
   việc ghép là: bỏ import/export, nối theo thứ tự phụ thuộc vào một scope.
   Chạy: node scripts/build-dist.mjs */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const ORDER = [
  'src/lib/util.js',
  'src/lib/plist.js',
  'src/lib/zip.js',
  'src/lib/png.js',
  'src/lib/qr.js',
  'src/lib/ipa.js',
  'src/lib/mediafire.js',
  'src/client.js',
  'src/ui.js',
  'src/index.js',
];

function stripModuleSyntax(source, file) {
  let out = source
    .replace(/^import[\s\S]*?from\s+'[^']+';\s*$/gm, '')
    .replace(/^export\s*\{[\s\S]*?\};\s*$/gm, '')
    .replace(/^export\s+default\s+.*$/gm, '');
  if (/^\s*(import|export)\s/m.test(out)) {
    throw new Error(file + ': còn import/export chưa xử lý được khi ghép bundle');
  }
  if (/\brequire\s*\(/.test(out) || /\bBuffer\s*[.(]/.test(out) ||
      /\bprocess\./.test(out)) {
    throw new Error(file + ': chứa API riêng của Node, không chạy trên Workers');
  }
  return out.trim();
}

const parts = ORDER.map((file) => {
  const source = readFileSync(join(root, file), 'utf8');
  return '/* ===== ' + file + ' ===== */\n' + stripModuleSyntax(source, file);
});

const bundle = '/* Lẩu IPA — Cloudflare Workers, bản ghép một file từ worker/src/.\n' +
  '   Sinh bằng: node worker/scripts/build-dist.mjs — đừng sửa tay file này. */\n' +
  parts.join('\n\n') +
  '\n\nexport default { fetch: handleFetch };\n';

mkdirSync(join(root, 'dist'), { recursive: true });
const outPath = join(root, 'dist', 'worker.js');
writeFileSync(outPath, bundle);
console.log('Đã ghi ' + outPath + ' — ' +
  Buffer.byteLength(bundle, 'utf8') + ' byte');
