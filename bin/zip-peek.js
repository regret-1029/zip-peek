#!/usr/bin/env node
'use strict';
// zip-peek: look inside a ZIP without extracting it.
// Usage: node bin/zip-peek.js [--json] [--check] [--list] [--top N] <file.zip> [...]
const fs = require('node:fs');
const { parseZip, formatBytes } = require('../lib/zip');

function usage() {
  console.error('usage: zip-peek [--json] [--check] [--list] [--top N] <file.zip> [more...]');
  console.error('  --json   machine-readable output');
  console.error('  --check  exit 1 if any archive is unparsable or has suspicious entries');
  console.error('  --list   list every entry, not just the largest');
  console.error('  --top N  how many largest files to show (default 5)');
}

function main(argv) {
  const opts = { json: false, check: false, list: false, top: 5 };
  const files = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--check') opts.check = true;
    else if (a === '--list') opts.list = true;
    else if (a === '--top') opts.top = Math.max(0, parseInt(argv[++i], 10) || 0);
    else if (a === '-h' || a === '--help') { usage(); return 0; }
    else if (a.startsWith('-')) { console.error(`unknown option: ${a}`); usage(); return 2; }
    else files.push(a);
  }
  if (!files.length) { usage(); return 2; }

  let failed = false;
  const results = [];
  for (const file of files) {
    try {
      const info = parseZip(fs.readFileSync(file));
      results.push({ file, ok: true, info });
      if (info.suspicious.length) failed = true;
    } catch (err) {
      results.push({ file, ok: false, error: err.message });
      failed = true;
    }
  }

  if (opts.json) {
    console.log(JSON.stringify(results.map((r) => r.ok ? {
      file: r.file, ok: true,
      archiveBytes: r.info.archiveBytes, zip64: r.info.zip64,
      entryCount: r.info.entryCount, fileCount: r.info.fileCount,
      directoryCount: r.info.directoryCount,
      compressedSize: r.info.compressedSize,
      uncompressedSize: r.info.uncompressedSize,
      ratio: r.info.ratio, encryptedCount: r.info.encryptedCount,
      oldest: r.info.oldest, newest: r.info.newest, comment: r.info.comment,
      suspicious: r.info.suspicious.map((e) => ({ name: e.name, warnings: e.warnings })),
      entries: r.info.entries,
    } : r), null, 2));
  } else {
    for (const r of results) {
      if (!r.ok) { console.log(`## ${r.file}\n\nERROR: ${r.error}\n`); continue; }
      const i = r.info;
      console.log(`## ${r.file}\n`);
      console.log(`- entries: ${i.entryCount} (${i.fileCount} files, ${i.directoryCount} dirs)` +
        `${i.zip64 ? ', ZIP64' : ''}`);
      console.log(`- size: ${formatBytes(i.archiveBytes)} archive -> ` +
        `${formatBytes(i.uncompressedSize)} unpacked` +
        (i.ratio ? ` (${i.ratio.toFixed(2)}x)` : ''));
      if (i.oldest) console.log(`- modified: ${i.oldest.slice(0, 10)} .. ${i.newest.slice(0, 10)}`);
      if (i.comment) console.log(`- comment: ${i.comment}`);
      const shown = opts.list ? i.entries : i.largest.slice(0, opts.top);
      if (shown.length) {
        console.log(`\n${opts.list ? 'All entries' : `Largest ${shown.length} files`}:\n`);
        console.log('| name | unpacked | packed | method | modified |');
        console.log('|---|---|---|---|---|');
        for (const e of shown) {
          console.log(`| ${e.name} | ${formatBytes(e.uncompressedSize)} | ` +
            `${formatBytes(e.compressedSize)} | ${e.methodName} | ` +
            `${e.modified ? e.modified.slice(0, 10) : '-'} |`);
        }
      }
      if (i.suspicious.length) {
        console.log('\nWarnings (do not extract blindly):\n');
        for (const e of i.suspicious) console.log(`- \`${e.name}\`: ${e.warnings.join(', ')}`);
      }
      console.log('');
    }
  }
  return opts.check && failed ? 1 : 0;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));
module.exports = { main };
