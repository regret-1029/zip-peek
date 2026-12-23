# zip-peek

Zero-dependency Node CLI that looks inside a ZIP archive **without
extracting it** — entry count, unpacked size, compression ratio, largest
files, date range — by parsing only the central directory. Nothing is
decompressed, so it is fast and safe on archives you don't trust yet.

It also flags entries you should not extract blindly:

- path traversal (`../evil.sh`), absolute paths, Windows drive paths
- backslash separators, null bytes in names
- symlinks and encrypted entries
- duplicate names (later entries silently overwrite earlier ones)
- zip-bomb shape: >100x expansion to >10 MiB from one entry

Built for the "someone sent me a zip, what's actually in it?" moment —
release bundles, dataset downloads, agent-generated archives — and as a CI
gate before an extraction step.

## Usage

```bash
node bin/zip-peek.js bundle.zip
node bin/zip-peek.js --list bundle.zip     # every entry, not just largest
node bin/zip-peek.js --top 10 *.zip
node bin/zip-peek.js --json bundle.zip     # machine-readable, all entries
node bin/zip-peek.js --check *.zip         # exit 1 if unparsable or suspicious
```

Output (real run):

```markdown
## demo.zip

- entries: 5 (3 files, 2 dirs)
- size: 196 KiB archive -> 203 KiB unpacked (1.04x)
- modified: 2026-12-23 .. 2026-12-23

Largest 3 files:

| name | unpacked | packed | method | modified |
|---|---|---|---|---|
| zippeek-demo/src/blob.bin | 195 KiB | 195 KiB | deflate | 2026-12-23 |
| zippeek-demo/readme.txt | 7.32 KiB | 49 B | deflate | 2026-12-23 |
| zippeek-demo/src/config.json | 8 B | 8 B | stored | 2026-12-23 |
```

A dangerous archive gets a warnings section, and `--check` exits 1:

```markdown
Warnings (do not extract blindly):

- `../evil.sh`: path traversal (..)
```

Details:

- ZIP64 archives supported (locator + record + per-entry extra fields)
- UTF-8 entry names (flag bit 11), archive and per-entry comments
- compression methods named (stored/deflate/bzip2/lzma/zstd/aes/...)
- CRC-32 per entry in `--json` output

## Library

```js
const { parseZip } = require('./lib/zip');
const info = parseZip(fs.readFileSync('bundle.zip'));
// { entries, entryCount, fileCount, directoryCount, compressedSize,
//   uncompressedSize, ratio, largest, suspicious, encryptedCount,
//   oldest, newest, comment, zip64, archiveBytes }
```

## Tests

```bash
node --test   # 9 tests, synthetic ZIP fixtures incl. traversal/symlink/bomb cases
```

Node >= 18. MIT license.
