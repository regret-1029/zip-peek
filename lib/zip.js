'use strict';
// zip-peek core: parse a ZIP archive's central directory without extracting.
// Only the End Of Central Directory record + central directory are read,
// so nothing is decompressed and no entry data is touched.

const EOCD_SIG = 0x06054b50;
const EOCD64_SIG = 0x06064b50;
const EOCD64_LOCATOR_SIG = 0x07064b50;
const CENTRAL_SIG = 0x02014b50;

const METHODS = {
  0: 'stored', 8: 'deflate', 9: 'deflate64', 12: 'bzip2', 14: 'lzma',
  93: 'zstd', 95: 'xz', 96: 'jpeg', 97: 'wavpack', 98: 'ppmd', 99: 'aes',
};

function findEocd(buf) {
  // EOCD is at most 22 bytes + 65535 bytes of comment from the end.
  const start = Math.max(0, buf.length - 22 - 0xffff);
  for (let i = buf.length - 22; i >= start; i--) {
    if (buf.readUInt32LE(i) !== EOCD_SIG) continue;
    const commentLen = buf.readUInt16LE(i + 20);
    if (i + 22 + commentLen === buf.length) return i;
  }
  throw new Error('not a ZIP file (no end-of-central-directory record)');
}

function dosDateTime(date, time) {
  if (!date) return null;
  const d = new Date(Date.UTC(
    ((date >> 9) & 0x7f) + 1980, ((date >> 5) & 0x0f) - 1, date & 0x1f,
    (time >> 11) & 0x1f, (time >> 5) & 0x3f, (time & 0x1f) * 2,
  ));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

// ZIP64 extra field (id 0x0001): 8-byte values, in order, only for the
// fields whose central-directory slot holds the 0xFFFFFFFF sentinel.
function zip64Extra(extra, entry) {
  let off = 0;
  while (off + 4 <= extra.length) {
    const id = extra.readUInt16LE(off);
    const size = extra.readUInt16LE(off + 2);
    const body = extra.subarray(off + 4, off + 4 + size);
    if (id === 0x0001) {
      let p = 0;
      const take = () => { const v = Number(body.readBigUInt64LE(p)); p += 8; return v; };
      if (entry.uncompressedSize === 0xffffffff) entry.uncompressedSize = take();
      if (entry.compressedSize === 0xffffffff) entry.compressedSize = take();
      if (entry.localHeaderOffset === 0xffffffff) entry.localHeaderOffset = take();
    }
    off += 4 + size;
  }
}

function suspiciousReasons(entry) {
  const reasons = [];
  const name = entry.name;
  if (name.includes('\0')) reasons.push('null byte in name');
  if (name.startsWith('/') || name.startsWith('\\')) reasons.push('absolute path');
  if (/^[a-zA-Z]:/.test(name)) reasons.push('windows drive path');
  if (name.split(/[\\/]/).includes('..')) reasons.push('path traversal (..)');
  if (name.includes('\\')) reasons.push('backslash separators');
  if (entry.encrypted) reasons.push('encrypted');
  if (entry.isSymlink) reasons.push('symlink');
  // Classic zip-bomb shape: huge expansion from a tiny payload.
  if (entry.uncompressedSize > 10 * 1024 * 1024 &&
      entry.compressedSize > 0 &&
      entry.uncompressedSize / entry.compressedSize > 100) {
    reasons.push('zip-bomb ratio (>100x, >10 MiB)');
  }
  return reasons;
}

function parseZip(buf) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  if (buf.length < 22) throw new Error('not a ZIP file (too small)');
  const eocd = findEocd(buf);
  let total = buf.readUInt16LE(eocd + 10);
  let cdSize = buf.readUInt32LE(eocd + 12);
  let cdOffset = buf.readUInt32LE(eocd + 16);
  const comment = buf.toString('utf8', eocd + 22);
  let zip64 = false;

  if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    zip64 = true;
    const loc = eocd - 20;
    if (loc < 0 || buf.readUInt32LE(loc) !== EOCD64_LOCATOR_SIG) {
      throw new Error('ZIP64 archive missing its locator record');
    }
    const recOff = Number(buf.readBigUInt64LE(loc + 8));
    if (buf.readUInt32LE(recOff) !== EOCD64_SIG) {
      throw new Error('ZIP64 end-of-central-directory record not found');
    }
    total = Number(buf.readBigUInt64LE(recOff + 32));
    cdSize = Number(buf.readBigUInt64LE(recOff + 40));
    cdOffset = Number(buf.readBigUInt64LE(recOff + 48));
  }
  if (cdOffset + cdSize > buf.length) {
    throw new Error('central directory extends past end of file (truncated?)');
  }

  const entries = [];
  let off = cdOffset;
  for (let i = 0; i < total; i++) {
    if (off + 46 > buf.length || buf.readUInt32LE(off) !== CENTRAL_SIG) {
      throw new Error(`central directory entry ${i} is corrupt`);
    }
    const flags = buf.readUInt16LE(off + 8);
    const method = buf.readUInt16LE(off + 10);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const externalAttrs = buf.readUInt32LE(off + 38);
    const nameBuf = buf.subarray(off + 46, off + 46 + nameLen);
    const entry = {
      name: nameBuf.toString(flags & 0x800 ? 'utf8' : 'latin1'),
      method,
      methodName: METHODS[method] || `method-${method}`,
      compressedSize: buf.readUInt32LE(off + 20),
      uncompressedSize: buf.readUInt32LE(off + 24),
      crc32: buf.readUInt32LE(off + 16).toString(16).padStart(8, '0'),
      modified: dosDateTime(buf.readUInt16LE(off + 14), buf.readUInt16LE(off + 12)),
      encrypted: Boolean(flags & 0x1),
      isDirectory: nameBuf.length > 0 && nameBuf[nameBuf.length - 1] === 0x2f,
      // Unix file type lives in the high 16 bits of external attributes.
      isSymlink: ((externalAttrs >>> 16) & 0o170000) === 0o120000,
      localHeaderOffset: buf.readUInt32LE(off + 42),
      comment: buf.toString('utf8', off + 46 + nameLen + extraLen,
        off + 46 + nameLen + extraLen + commentLen),
    };
    zip64Extra(buf.subarray(off + 46 + nameLen, off + 46 + nameLen + extraLen), entry);
    entry.ratio = entry.compressedSize > 0
      ? entry.uncompressedSize / entry.compressedSize : null;
    entry.warnings = suspiciousReasons(entry);
    entries.push(entry);
    off += 46 + nameLen + extraLen + commentLen;
  }

  const seen = new Map();
  for (const e of entries) seen.set(e.name, (seen.get(e.name) || 0) + 1);
  for (const e of entries) {
    if (seen.get(e.name) > 1) e.warnings.push('duplicate name');
  }

  const files = entries.filter((e) => !e.isDirectory);
  const sum = (key) => entries.reduce((a, e) => a + e[key], 0);
  const compressed = sum('compressedSize');
  const uncompressed = sum('uncompressedSize');
  const dates = entries.map((e) => e.modified).filter(Boolean).sort();
  return {
    entries,
    comment,
    zip64,
    archiveBytes: buf.length,
    entryCount: entries.length,
    fileCount: files.length,
    directoryCount: entries.length - files.length,
    compressedSize: compressed,
    uncompressedSize: uncompressed,
    ratio: compressed > 0 ? uncompressed / compressed : null,
    largest: [...files].sort((a, b) => b.uncompressedSize - a.uncompressedSize),
    encryptedCount: entries.filter((e) => e.encrypted).length,
    suspicious: entries.filter((e) => e.warnings.length > 0),
    oldest: dates[0] || null,
    newest: dates[dates.length - 1] || null,
  };
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
  return `${v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2)} ${units[u]}`;
}

module.exports = { parseZip, formatBytes, METHODS };
