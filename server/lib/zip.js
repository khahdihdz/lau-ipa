'use strict';
/* Safe ZIP central-directory reader for IPA analysis. Zero dependencies.
   Only extracts small entries (Info.plist, mobileprovision, icon) with
   hard caps; never extracts the whole archive. Guards: path traversal,
   zip bombs (entry count / total uncompressed / ratio), ZIP64 sizes. */
const fs = require('fs');
const zlib = require('zlib');

const MAX_ENTRIES = 50000;
const MAX_CENTRAL_DIR = 64 * 1024 * 1024;
const MAX_TOTAL_UNCOMPRESSED = 8 * 1024 * 1024 * 1024;
const MAX_RATIO = 200;

async function readRange(fd, offset, length) {
  const buf = Buffer.alloc(length);
  const { bytesRead } = await fd.read(buf, 0, length, offset);
  if (bytesRead !== length) throw new Error('File bị cắt ngắn (đọc thiếu dữ liệu zip)');
  return buf;
}

function isUnsafePath(name) {
  if (!name || name.startsWith('/') || name.startsWith('\\')) return true;
  if (/^[A-Za-z]:/.test(name)) return true;
  const parts = name.split(/[\\/]/);
  return parts.some((p) => p === '..');
}

/** List entries of a zip file. Returns [{name, method, compressedSize, size, localOffset}] */
async function listEntries(filePath) {
  const stat = await fs.promises.stat(filePath);
  const fd = await fs.promises.open(filePath, 'r');
  try {
    if (stat.size < 22) throw new Error('File quá nhỏ, không phải file IPA/zip hợp lệ');
    const tailLen = Math.min(stat.size, 22 + 65536);
    const tail = await readRange(fd, stat.size - tailLen, tailLen);
    let eocdPos = -1;
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === 0x06054b50) { eocdPos = i; break; }
    }
    if (eocdPos === -1) throw new Error('Không tìm thấy cấu trúc zip (thiếu End of Central Directory) — file không phải IPA hợp lệ');
    let entryCount = tail.readUInt16LE(eocdPos + 10);
    let cdSize = tail.readUInt32LE(eocdPos + 12);
    let cdOffset = tail.readUInt32LE(eocdPos + 16);

    if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      // ZIP64: locator is the 20 bytes right before EOCD.
      const eocdAbs = stat.size - tailLen + eocdPos;
      if (eocdAbs < 20) throw new Error('ZIP64 locator bị thiếu');
      const loc = await readRange(fd, eocdAbs - 20, 20);
      if (loc.readUInt32LE(0) !== 0x07064b50) throw new Error('ZIP64 locator không hợp lệ');
      const eocd64Offset = Number(loc.readBigUInt64LE(8));
      const eocd64 = await readRange(fd, eocd64Offset, 56);
      if (eocd64.readUInt32LE(0) !== 0x06064b50) throw new Error('ZIP64 EOCD không hợp lệ');
      entryCount = Number(eocd64.readBigUInt64LE(32));
      cdSize = Number(eocd64.readBigUInt64LE(40));
      cdOffset = Number(eocd64.readBigUInt64LE(48));
    }
    if (entryCount > MAX_ENTRIES) {
      throw new Error('File zip có quá nhiều mục (' + entryCount + '), vượt giới hạn an toàn ' + MAX_ENTRIES);
    }
    if (cdSize > MAX_CENTRAL_DIR) throw new Error('Central directory của zip quá lớn, từ chối vì an toàn');
    if (cdOffset + cdSize > stat.size) throw new Error('Central directory nằm ngoài file — file IPA hỏng');

    const cd = await readRange(fd, cdOffset, cdSize);
    const entries = [];
    let p = 0;
    let totalUncompressed = 0;
    let totalCompressed = 0;
    for (let i = 0; i < entryCount; i++) {
      if (p + 46 > cd.length || cd.readUInt32LE(p) !== 0x02014b50) {
        throw new Error('Central directory hỏng tại mục thứ ' + (i + 1));
      }
      const method = cd.readUInt16LE(p + 10);
      let compressedSize = cd.readUInt32LE(p + 20);
      let size = cd.readUInt32LE(p + 24);
      const nameLen = cd.readUInt16LE(p + 28);
      const extraLen = cd.readUInt16LE(p + 30);
      const commentLen = cd.readUInt16LE(p + 32);
      let localOffset = cd.readUInt32LE(p + 42);
      const name = cd.toString('utf8', p + 46, p + 46 + nameLen);
      // ZIP64 extra field (0x0001): values appear in order size, compressedSize,
      // localOffset, disk — only for fields saturated at 0xffffffff.
      let ep = p + 46 + nameLen;
      const extraEnd = ep + extraLen;
      while (ep + 4 <= extraEnd) {
        const tag = cd.readUInt16LE(ep);
        const len = cd.readUInt16LE(ep + 2);
        if (tag === 0x0001) {
          let q = ep + 4;
          if (size === 0xffffffff) { size = Number(cd.readBigUInt64LE(q)); q += 8; }
          if (compressedSize === 0xffffffff) { compressedSize = Number(cd.readBigUInt64LE(q)); q += 8; }
          if (localOffset === 0xffffffff) { localOffset = Number(cd.readBigUInt64LE(q)); q += 8; }
        }
        ep += 4 + len;
      }
      if (isUnsafePath(name)) {
        throw new Error('File zip chứa đường dẫn nguy hiểm: ' + name);
      }
      totalUncompressed += size;
      totalCompressed += compressedSize;
      entries.push({ name, method, compressedSize, size, localOffset });
      p += 46 + nameLen + extraLen + commentLen;
    }
    if (totalUncompressed > MAX_TOTAL_UNCOMPRESSED) {
      throw new Error('Tổng dung lượng giải nén vượt giới hạn an toàn (nghi zip bomb)');
    }
    if (totalCompressed > 0 && totalUncompressed / totalCompressed > MAX_RATIO && totalUncompressed > 100 * 1024 * 1024) {
      throw new Error('Tỉ lệ nén bất thường (nghi zip bomb), từ chối xử lý');
    }
    return entries;
  } finally {
    await fd.close();
  }
}

/** Extract one small entry to a Buffer with a hard output cap. */
async function extractEntry(filePath, entry, maxBytes) {
  if (entry.size > maxBytes) {
    throw new Error('Mục ' + entry.name + ' quá lớn (' + entry.size + ' byte), vượt giới hạn ' + maxBytes);
  }
  const fd = await fs.promises.open(filePath, 'r');
  try {
    const header = await readRange(fd, entry.localOffset, 30);
    if (header.readUInt32LE(0) !== 0x04034b50) throw new Error('Local header hỏng tại ' + entry.name);
    const nameLen = header.readUInt16LE(26);
    const extraLen = header.readUInt16LE(28);
    const dataOffset = entry.localOffset + 30 + nameLen + extraLen;
    if (entry.compressedSize > maxBytes * 2 + 1024 * 1024) {
      throw new Error('Dữ liệu nén của ' + entry.name + ' quá lớn');
    }
    const compressed = await readRange(fd, dataOffset, entry.compressedSize);
    if (entry.method === 0) return compressed;
    if (entry.method === 8) {
      return zlib.inflateRawSync(compressed, { maxOutputLength: maxBytes });
    }
    throw new Error('Phương thức nén zip không hỗ trợ: ' + entry.method);
  } finally {
    await fd.close();
  }
}

module.exports = { listEntries, extractEntry, isUnsafePath };
