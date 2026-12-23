# zip-peek

Inspect a ZIP archive (entries, unpacked size, ratio, largest files,
suspicious paths) without extracting or decompressing anything.
Zero-dependency Node >= 18.

## When to use

- Before extracting an untrusted or unfamiliar zip: check for path
  traversal (`../`), absolute/drive paths, symlinks, encrypted entries,
  duplicate names and zip-bomb ratios.
- Verifying a release/dataset bundle really contains what it should,
  and how big it gets unpacked, without unzipping it.
- CI gate: `--check` exits 1 when an archive is unparsable or suspicious.

## Commands

```bash
node bin/zip-peek.js [--json] [--check] [--list] [--top N] <file.zip> [more...]
```

Parses only the central directory (ZIP64 supported), so it never
decompresses entry data.
