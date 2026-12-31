'use strict';

/**
 * Tests for the untrusted archive intake.
 *
 * Every malicious case here is a real archive built byte by byte, not a mock:
 * if the extractor would write outside its root or create a symlink, these tests
 * would catch it. The limits are deliberately tiny so the size/count cases run
 * without allocating hundreds of megabytes.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');

const { extractArchive, ArchiveRejected, REJECT } = require('./secure-archive.js');

// ---------------------------------------------------------------- tar builder

function octal(value, width) {
  return Buffer.from(value.toString(8).padStart(width - 1, '0') + '\0', 'ascii');
}

function tarHeader({ name, size = 0, type = '0', mode = 0o644, linkname = '', prefix = '' }) {
  const h = Buffer.alloc(512);
  Buffer.from(name, 'utf8').copy(h, 0, 0, 100);
  octal(mode, 8).copy(h, 100);
  octal(0, 8).copy(h, 108);
  octal(0, 8).copy(h, 116);
  octal(size, 12).copy(h, 124);
  octal(0, 12).copy(h, 136);
  h.fill(0x20, 148, 156);
  h.write(type, 156, 1, 'ascii');
  Buffer.from(linkname, 'utf8').copy(h, 157, 0, 100);
  h.write('ustar', 257, 6, 'ascii');
  h[262] = 0;
  h.write('00', 263, 2, 'ascii');
  if (prefix) Buffer.from(prefix, 'utf8').copy(h, 345, 0, 155);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += h[i];
  h.write(sum.toString(8).padStart(6, '0'), 148, 6, 'ascii');
  h[154] = 0;
  h[155] = 0x20;
  return h;
}

function padded(content) {
  const buf = Buffer.alloc(Math.ceil(content.length / 512) * 512 || 0);
  content.copy(buf);
  return buf;
}

function buildTar(entries) {
  const parts = [];
  for (const e of entries) {
    const content = Buffer.isBuffer(e.content) ? e.content : Buffer.from(e.content || '', 'utf8');
    const size = e.sizeOverride !== undefined ? e.sizeOverride : content.length;
    const h = tarHeader({
      name: e.name,
      size,
      type: e.type || '0',
      linkname: e.linkname || '',
      prefix: e.prefix || '',
    });
    if (e.corruptChecksum) h[148] = h[148] === 0x30 ? 0x31 : 0x30;
    parts.push(h);
    if (typeof e.contentOverride === 'number') {
      parts.push(Buffer.alloc(e.contentOverride));
    } else if (content.length > 0 || size > 0) {
      parts.push(padded(content));
    }
  }
  parts.push(Buffer.alloc(512), Buffer.alloc(512));
  return Buffer.concat(parts);
}

function tgz(entries) {
  return zlib.gzipSync(buildTar(entries));
}

function paxRecord(key, value) {
  const body = `${key}=${value}\n`;
  let total = String(body.length).length + 1 + body.length;
  while (String(total).length + 1 + body.length !== total) {
    total = String(total).length + 1 + body.length;
  }
  return `${total} ${body}`;
}

// ------------------------------------------------------------------- harness

function freshDest() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sa-intake-'));
  return { base, dest: path.join(base, 'out') };
}

async function expectReject(code, buffer, options) {
  const { base, dest } = freshDest();
  try {
    await assert.rejects(
      () => extractArchive(buffer, dest, options),
      (err) => {
        assert.ok(err instanceof ArchiveRejected, `expected ArchiveRejected, got ${err && err.name}: ${err && err.message}`);
        assert.equal(err.code, code, `expected ${code}, got ${err.code} (${err.message})`);
        return true;
      }
    );
    assert.equal(fs.existsSync(dest), false, 'a rejected archive must not leave the destination behind');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

// --------------------------------------------------------------------- tests

test('extracts a normal archive and writes real content', async () => {
  const { base, dest } = freshDest();
  try {
    const archive = tgz([
      { name: 'README.md', content: '# hello\n' },
      { name: 'src/', type: '5' },
      { name: 'src/index.js', content: 'module.exports = 1;\n' },
    ]);
    const stats = await extractArchive(archive, dest);
    assert.equal(stats.files, 2);
    assert.equal(stats.directories, 1);
    assert.equal(fs.readFileSync(path.join(dest, 'README.md'), 'utf8'), '# hello\n');
    assert.equal(fs.readFileSync(path.join(dest, 'src', 'index.js'), 'utf8'), 'module.exports = 1;\n');

    const mode = fs.statSync(path.join(dest, 'src', 'index.js')).mode & 0o777;
    assert.equal(mode & 0o111, 0, 'extracted files must never be executable');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('rejects a ../ traversal entry', async () => {
  await expectReject(REJECT.PATH_TRAVERSAL, tgz([{ name: '../evil.js', content: 'x' }]));
});

test('rejects a traversal hidden after a valid-looking prefix', async () => {
  await expectReject(REJECT.PATH_TRAVERSAL, tgz([{ name: 'ok/../../evil.js', content: 'x' }]));
});

test('rejects an absolute path', async () => {
  await expectReject(REJECT.ABSOLUTE_PATH, tgz([{ name: '/etc/passwd', content: 'x' }]));
});

test('rejects a Windows drive-relative segment', async () => {
  await expectReject(REJECT.PATH_ESCAPES_ROOT, tgz([{ name: 'src/C:evil.js', content: 'x' }]));
});

test('rejects a backslash in a path', async () => {
  await expectReject(REJECT.BACKSLASH_IN_PATH, tgz([{ name: 'src\\..\\evil.js', content: 'x' }]));
});

test('rejects a traversal smuggled through the USTAR prefix', async () => {
  await expectReject(REJECT.PATH_TRAVERSAL, tgz([{ name: 'evil.js', prefix: '../../', content: 'x' }]));
});

test('rejects a symlink entry', async () => {
  await expectReject(REJECT.SYMLINK_REJECTED, tgz([{ name: 'link', type: '2', linkname: '/etc/passwd' }]));
});

test('rejects a hardlink entry', async () => {
  await expectReject(REJECT.HARDLINK_REJECTED, tgz([{ name: 'hard', type: '1', linkname: 'README.md' }]));
});

test('rejects a character device entry', async () => {
  await expectReject(REJECT.DEVICE_REJECTED, tgz([{ name: 'dev', type: '3' }]));
});

test('rejects a block device entry', async () => {
  await expectReject(REJECT.DEVICE_REJECTED, tgz([{ name: 'dev', type: '4' }]));
});

test('rejects a FIFO entry', async () => {
  await expectReject(REJECT.FIFO_REJECTED, tgz([{ name: 'pipe', type: '6' }]));
});

test('rejects an unknown entry type', async () => {
  await expectReject(REJECT.UNSUPPORTED_ENTRY_TYPE, tgz([{ name: 'x', type: '7' }]));
});

test('rejects a duplicate entry that could overwrite a validated file', async () => {
  await expectReject(
    REJECT.DUPLICATE_ENTRY,
    tgz([
      { name: 'a.js', content: 'safe' },
      { name: 'a.js', content: 'evil' },
    ])
  );
});

test('rejects an archive with too many entries', async () => {
  const entries = [];
  for (let i = 0; i < 5; i++) entries.push({ name: `f${i}.js`, content: 'x' });
  await expectReject(REJECT.ENTRY_LIMIT_EXCEEDED, tgz(entries), { maxEntries: 3 });
});

test('rejects a path deeper than the limit', async () => {
  await expectReject(REJECT.PATH_DEPTH_EXCEEDED, tgz([{ name: 'a/b/c/d/e.js', content: 'x' }]), {
    maxPathDepth: 3,
  });
});

test('rejects a path longer than the limit', async () => {
  await expectReject(REJECT.PATH_LENGTH_EXCEEDED, tgz([{ name: 'a/verylongname.js', content: 'x' }]), {
    maxPathLength: 10,
  });
});

test('rejects an extracted-size overrun', async () => {
  await expectReject(
    REJECT.EXTRACTED_SIZE_EXCEEDED,
    tgz([{ name: 'big.bin', content: Buffer.alloc(4096, 0x41) }]),
    { maxExtractedBytes: 1024 }
  );
});

test('rejects a compression bomb while inflating', async () => {
  // 8 MiB of zeros compresses to a few KiB; the cap must stop it mid-inflation.
  await expectReject(
    REJECT.EXTRACTED_SIZE_EXCEEDED,
    tgz([{ name: 'bomb.bin', content: Buffer.alloc(8 * 1024 * 1024, 0) }]),
    { maxExtractedBytes: 64 * 1024 }
  );
});

test('rejects compressed input over the compressed-size limit', async () => {
  await expectReject(REJECT.COMPRESSED_SIZE_EXCEEDED, tgz([{ name: 'a.js', content: 'x' }]), {
    maxCompressedBytes: 10,
  });
});

test('rejects bytes that are not gzip at all', async () => {
  await expectReject(REJECT.INVALID_GZIP, Buffer.from('this is not gzip'));
});

test('rejects a header with a bad checksum', async () => {
  await expectReject(REJECT.INVALID_CHECKSUM, tgz([{ name: 'a.js', content: 'x', corruptChecksum: true }]));
});

test('rejects a truncated archive instead of writing partial content', async () => {
  const full = zlib.gunzipSync(tgz([{ name: 'a.js', content: Buffer.alloc(2048, 0x41) }]));
  // Slice into the file content itself, not just the trailing zero blocks: the
  // header claims a size larger than the bytes actually present.
  const truncated = full.subarray(0, full.length - 1500);
  await expectReject(REJECT.INVALID_TAR, zlib.gzipSync(truncated));
});

test('accepts an archive that omits the trailing zero blocks', async () => {
  // The end-of-archive marker is not a security boundary; a missing terminator
  // is tolerated rather than treated as corruption.
  const full = zlib.gunzipSync(tgz([{ name: 'a.js', content: 'ok' }]));
  const withoutTerminator = full.subarray(0, full.length - 1024);
  const { base, dest } = freshDest();
  try {
    const stats = await extractArchive(zlib.gzipSync(withoutTerminator), dest);
    assert.equal(stats.files, 1);
    assert.equal(fs.readFileSync(path.join(dest, 'a.js'), 'utf8'), 'ok');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('accepts a long path delivered through a pax header', async () => {
  const longName = `${'x'.repeat(120)}.js`;
  const pax = paxRecord('path', longName);
  const archive = tgz([
    { name: 'pax-header', type: 'x', content: pax },
    { name: 'placeholder.js', content: 'ok' },
  ]);
  const { base, dest } = freshDest();
  try {
    const stats = await extractArchive(archive, dest);
    assert.equal(stats.files, 1);
    assert.equal(fs.readFileSync(path.join(dest, longName), 'utf8'), 'ok');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('rejects a symlink smuggled through a pax linkpath', async () => {
  const pax = paxRecord('linkpath', '/etc/passwd');
  await expectReject(
    REJECT.SYMLINK_REJECTED,
    tgz([
      { name: 'pax-header', type: 'x', content: pax },
      { name: 'link', content: '' },
    ])
  );
});

test('refuses to extract into a non-empty destination', async () => {
  const { base, dest } = freshDest();
  try {
    fs.mkdirSync(dest, { recursive: true });
    fs.writeFileSync(path.join(dest, 'existing.txt'), 'leftover');
    await assert.rejects(
      () => extractArchive(tgz([{ name: 'a.js', content: 'x' }]), dest),
      (err) => err instanceof ArchiveRejected && err.code === REJECT.DEST_NOT_EMPTY
    );
    assert.ok(fs.existsSync(path.join(dest, 'existing.txt')), 'existing data must be untouched');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
