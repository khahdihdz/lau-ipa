/* Đọc central directory của zip qua hàm đọc theo khoảng (range reader):
   reader(offset, length) -> Promise<Uint8Array> đúng length byte.
   Cùng một code chạy cho: File trong trình duyệt (slice), object R2
   (range get) và test Node (bộ nhớ). Chỉ trích các mục nhỏ (Info.plist,
   mobileprovision, icon) với trần cứng; không giải nén cả archive.
   Chống: path traversal, zip bomb (số mục / tổng giải nén / tỉ lệ), ZIP64. */
import { inflateRawBytes } from './util.js';

const ZIP_MAX_ENTRIES = 50000;
const ZIP_MAX_CENTRAL_DIR = 64 * 1024 * 1024;
const ZIP_MAX_TOTAL_UNCOMPRESSED = 8 * 1024 * 1024 * 1024;
const ZIP_MAX_RATIO = 200;

function zipU16(bytes, p) { return bytes[p] | (bytes[p + 1] << 8); }
function zipU32(bytes, p) {
  return (bytes[p] | (bytes[p + 1] << 8) | (bytes[p + 2] << 16) |
    (bytes[p + 3] << 24)) >>> 0;
}
function zipU64(bytes, p) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return Number(view.getBigUint64(p, true));
}
function isUnsafePath(name) {
  if (!name || name.startsWith('/') || name.startsWith('\\')) return true;
  if (/^[A-Za-z]:/.test(name)) return true;
  return name.split(/[\\/]/).some((part) => part === '..');
}

async function zipReadExact(reader, offset, length) {
  const bytes = await reader(offset, length);
  if (!bytes || bytes.length !== length) {
    throw new Error('File bị cắt ngắn (đọc thiếu dữ liệu zip)');
  }
  return bytes;
}

/** Liệt kê mục zip: [{name, method, compressedSize, size, localOffset}] */
async function listZipEntries(reader, totalSize) {
  if (totalSize < 22) throw new Error('File quá nhỏ, không phải file IPA/zip hợp lệ');
  const tailLen = Math.min(totalSize, 22 + 65536);
  const tail = await zipReadExact(reader, totalSize - tailLen, tailLen);
  let eocdPos = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (zipU32(tail, i) === 0x06054b50) { eocdPos = i; break; }
  }
  if (eocdPos === -1) {
    throw new Error('Không tìm thấy cấu trúc zip (thiếu End of Central Directory) — file không phải IPA hợp lệ');
  }
  let entryCount = zipU16(tail, eocdPos + 10);
  let cdSize = zipU32(tail, eocdPos + 12);
  let cdOffset = zipU32(tail, eocdPos + 16);

  if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const eocdAbs = totalSize - tailLen + eocdPos;
    if (eocdAbs < 20) throw new Error('ZIP64 locator bị thiếu');
    const loc = await zipReadExact(reader, eocdAbs - 20, 20);
    if (zipU32(loc, 0) !== 0x07064b50) throw new Error('ZIP64 locator không hợp lệ');
    const eocd64 = await zipReadExact(reader, zipU64(loc, 8), 56);
    if (zipU32(eocd64, 0) !== 0x06064b50) throw new Error('ZIP64 EOCD không hợp lệ');
    entryCount = zipU64(eocd64, 32);
    cdSize = zipU64(eocd64, 40);
    cdOffset = zipU64(eocd64, 48);
  }
  if (entryCount > ZIP_MAX_ENTRIES) {
    throw new Error('File zip có quá nhiều mục (' + entryCount + '), vượt giới hạn an toàn ' + ZIP_MAX_ENTRIES);
  }
  if (cdSize > ZIP_MAX_CENTRAL_DIR) {
    throw new Error('Central directory của zip quá lớn, từ chối vì an toàn');
  }
  if (cdOffset + cdSize > totalSize) {
    throw new Error('Central directory nằm ngoài file — file IPA hỏng');
  }

  const cd = await zipReadExact(reader, cdOffset, cdSize);
  const entries = [];
  let p = 0;
  let totalUncompressed = 0;
  let totalCompressed = 0;
  for (let i = 0; i < entryCount; i++) {
    if (p + 46 > cd.length || zipU32(cd, p) !== 0x02014b50) {
      throw new Error('Central directory hỏng tại mục thứ ' + (i + 1));
    }
    const method = zipU16(cd, p + 10);
    let compressedSize = zipU32(cd, p + 20);
    let size = zipU32(cd, p + 24);
    const nameLen = zipU16(cd, p + 28);
    const extraLen = zipU16(cd, p + 30);
    const commentLen = zipU16(cd, p + 32);
    let localOffset = zipU32(cd, p + 42);
    const name = new TextDecoder('utf-8')
      .decode(cd.subarray(p + 46, p + 46 + nameLen));
    let ep = p + 46 + nameLen;
    const extraEnd = ep + extraLen;
    while (ep + 4 <= extraEnd) {
      const tag = zipU16(cd, ep);
      const len = zipU16(cd, ep + 2);
      if (tag === 0x0001) {
        let q = ep + 4;
        if (size === 0xffffffff) { size = zipU64(cd, q); q += 8; }
        if (compressedSize === 0xffffffff) { compressedSize = zipU64(cd, q); q += 8; }
        if (localOffset === 0xffffffff) { localOffset = zipU64(cd, q); q += 8; }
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
  if (totalUncompressed > ZIP_MAX_TOTAL_UNCOMPRESSED) {
    throw new Error('Tổng dung lượng giải nén vượt giới hạn an toàn (nghi zip bomb)');
  }
  if (totalCompressed > 0 && totalUncompressed / totalCompressed > ZIP_MAX_RATIO &&
      totalUncompressed > 100 * 1024 * 1024) {
    throw new Error('Tỉ lệ nén bất thường (nghi zip bomb), từ chối xử lý');
  }
  return entries;
}

async function zipEntryDataOffset(reader, entry) {
  const header = await zipReadExact(reader, entry.localOffset, 30);
  if (zipU32(header, 0) !== 0x04034b50) {
    throw new Error('Local header hỏng tại ' + entry.name);
  }
  return entry.localOffset + 30 + zipU16(header, 26) + zipU16(header, 28);
}

/** Trích một mục nhỏ ra Uint8Array với trần cứng. */
async function extractZipEntry(reader, entry, maxBytes) {
  if (entry.size > maxBytes) {
    throw new Error('Mục ' + entry.name + ' quá lớn (' + entry.size +
      ' byte), vượt giới hạn ' + maxBytes);
  }
  if (entry.compressedSize > maxBytes * 2 + 1024 * 1024) {
    throw new Error('Dữ liệu nén của ' + entry.name + ' quá lớn');
  }
  const dataOffset = await zipEntryDataOffset(reader, entry);
  const compressed = await zipReadExact(reader, dataOffset, entry.compressedSize);
  if (entry.method === 0) return compressed;
  if (entry.method === 8) return inflateRawBytes(compressed, maxBytes);
  throw new Error('Phương thức nén zip không hỗ trợ: ' + entry.method);
}

/** Đọc tối đa maxBytes byte đầu của một mục (vd header Mach-O của file
    thực thi rất lớn) mà không giải nén toàn bộ. */
async function extractZipEntryPrefix(reader, entry, maxBytes) {
  const dataOffset = await zipEntryDataOffset(reader, entry);
  if (entry.method === 0) {
    return zipReadExact(reader, dataOffset, Math.min(entry.size, maxBytes));
  }
  if (entry.method !== 8) {
    throw new Error('Phương thức nén zip không hỗ trợ: ' + entry.method);
  }
  // Dữ liệu nén của vài byte đầu nằm ở đầu stream; đọc một đoạn nén giới hạn
  // rồi giải nén dần, dừng ngay khi đủ byte cần.
  const compLen = Math.min(entry.compressedSize, 256 * 1024);
  const compressed = await zipReadExact(reader, dataOffset, compLen);
  const stream = new Blob([compressed]).stream()
    .pipeThrough(new DecompressionStream('deflate-raw'));
  const streamReader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await streamReader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
  } catch (err) {
    if (total === 0) throw err; // đoạn nén bị cắt giữa chừng là bình thường
  } finally {
    await streamReader.cancel().catch(() => {});
  }
  const out = new Uint8Array(Math.min(total, maxBytes));
  let p = 0;
  for (const c of chunks) {
    const take = Math.min(c.length, out.length - p);
    out.set(c.subarray(0, take), p);
    p += take;
    if (p >= out.length) break;
  }
  return out;
}

export { listZipEntries, extractZipEntry, extractZipEntryPrefix, isUnsafePath,
  ZIP_MAX_ENTRIES, ZIP_MAX_CENTRAL_DIR, ZIP_MAX_TOTAL_UNCOMPRESSED, ZIP_MAX_RATIO,
  zipU16, zipU32, zipU64, zipReadExact, zipEntryDataOffset };
