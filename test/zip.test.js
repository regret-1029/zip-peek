'use strict';
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('node:zlib');
const { parseZip, formatBytes } = require('../lib/zip');

// --- minimal ZIP writer for fixtures (stored + deflate, no data descriptors)
const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function buildZip(items, comment = '') {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const item of items) {
    const name = Buffer.from(item.name, 'utf8');
    const data = item.data || Buffer.alloc(0);
    const method = item.method ?? (data.length ? 8 : 0);
    const packed = method === 8 ? zlib.deflateRawSync(data) : data;
    const flags = item.flags ?? 0x800; // UTF-8 names
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(packed.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    locals.push(local, name, packed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE((3 << 8) | 20, 4); // made by Unix
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    // DOS date/time: 2026-12-23 09:51:20
    central.writeUInt16LE((9 << 11) | (51 << 5) | 10, 12);
    central.writeUInt16LE(((2026 - 1980) << 9) | (12 << 5) | 23, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(item.fakeCompressed ?? packed.length, 20);
    central.writeUInt32LE(item.fakeUncompressed ?? data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(((item.unixMode ?? 0o100644) << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += 30 + name.length + packed.length;
  }
  const cd = Buffer.concat(centrals);
  const commentBuf = Buffer.from(comment, 'utf8');
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(items.length, 8);
  eocd.writeUInt16LE(items.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(commentBuf.length, 20);
  return Buffer.concat([...locals, cd, eocd, commentBuf]);
}

test('parses stored + deflated entries with sizes and ratio', () => {
  const info = parseZip(buildZip([
    { name: 'readme.txt', data: Buffer.from('hello '.repeat(100)), method: 8 },
    { name: 'raw.bin', data: Buffer.from([1, 2, 3, 4]), method: 0 },
  ]));
  assert.strictEqual(info.entryCount, 2);
  assert.strictEqual(info.fileCount, 2);
  assert.strictEqual(info.uncompressedSize, 604);
  assert.ok(info.ratio > 1);
  assert.strictEqual(info.entries[0].methodName, 'deflate');
  assert.strictEqual(info.entries[1].methodName, 'stored');
  assert.strictEqual(info.largest[0].name, 'readme.txt');
  assert.strictEqual(info.suspicious.length, 0);
});

test('counts directories separately and reads archive comment', () => {
  const info = parseZip(buildZip([
    { name: 'src/', data: Buffer.alloc(0) },
    { name: 'src/index.js', data: Buffer.from('x') },
  ], 'release bundle'));
  assert.strictEqual(info.directoryCount, 1);
  assert.strictEqual(info.fileCount, 1);
  assert.strictEqual(info.comment, 'release bundle');
});

test('decodes UTF-8 names and DOS timestamps', () => {
  const info = parseZip(buildZip([{ name: '恩施/腊肉.txt', data: Buffer.from('ok') }]));
  assert.strictEqual(info.entries[0].name, '恩施/腊肉.txt');
  assert.strictEqual(info.newest, '2026-12-23T09:51:20.000Z');
});

test('flags path traversal, absolute and drive paths', () => {
  const info = parseZip(buildZip([
    { name: '../evil.sh', data: Buffer.from('x') },
    { name: '/etc/passwd', data: Buffer.from('x') },
    { name: 'C:\\windows\\evil.dll', data: Buffer.from('x') },
    { name: 'fine/nested/../ok.txt', data: Buffer.from('x') },
  ]));
  const byName = Object.fromEntries(info.entries.map((e) => [e.name, e.warnings]));
  assert.ok(byName['../evil.sh'].some((w) => w.includes('traversal')));
  assert.ok(byName['/etc/passwd'].some((w) => w.includes('absolute')));
  assert.ok(byName['C:\\windows\\evil.dll'].some((w) => w.includes('drive')));
  assert.strictEqual(info.suspicious.length, 4); // nested .. counts too
});

test('flags symlinks and encrypted entries', () => {
  const info = parseZip(buildZip([
    { name: 'link', data: Buffer.from('/etc/passwd'), unixMode: 0o120777 },
    { name: 'secret.txt', data: Buffer.from('x'), flags: 0x801 },
  ]));
  assert.ok(info.entries[0].isSymlink);
  assert.ok(info.entries[0].warnings.includes('symlink'));
  assert.strictEqual(info.encryptedCount, 1);
  assert.ok(info.entries[1].warnings.includes('encrypted'));
});

test('flags duplicate names and zip-bomb ratios', () => {
  const info = parseZip(buildZip([
    { name: 'a.txt', data: Buffer.from('1') },
    { name: 'a.txt', data: Buffer.from('2') },
    { name: 'bomb.bin', data: Buffer.from('x'), fakeCompressed: 1000, fakeUncompressed: 50 * 1024 * 1024 },
  ]));
  assert.ok(info.entries[0].warnings.includes('duplicate name'));
  assert.ok(info.entries[2].warnings.some((w) => w.includes('zip-bomb')));
});

test('rejects non-ZIP and truncated input', () => {
  assert.throws(() => parseZip(Buffer.from('definitely not a zip archive......')), /not a ZIP/);
  assert.throws(() => parseZip(Buffer.alloc(4)), /too small/);
  const good = buildZip([{ name: 'a.txt', data: Buffer.from('hello') }]);
  assert.throws(() => parseZip(good.subarray(0, good.length - 30)), /not a ZIP|corrupt|truncated/);
});

test('handles an empty archive', () => {
  const info = parseZip(buildZip([]));
  assert.strictEqual(info.entryCount, 0);
  assert.strictEqual(info.ratio, null);
  assert.strictEqual(info.oldest, null);
});

test('formatBytes scales units', () => {
  assert.strictEqual(formatBytes(512), '512 B');
  assert.strictEqual(formatBytes(1536), '1.50 KiB');
  assert.strictEqual(formatBytes(5 * 1024 * 1024), '5.00 MiB');
});
