'use strict';

/**
 * Sentinel: secure archive intake.
 *
 * Extracts a gzip-compressed tar archive that arrived from an untrusted source
 * (a user-uploaded repository) into a fresh directory, enforcing every hard limit
 * before and while bytes hit the filesystem.
 *
 * This is deliberately NOT the `execSync('tar ...')` pattern used elsewhere in
 * the worker. That pattern hands the archive to the platform tar binary with no
 * entry validation: no traversal rejection, no symlink control, no size caps. It
 * is acceptable for a registry tarball whose bytes come from npm; it is not
 * acceptable for arbitrary code pulled off the internet.
 *
 * Threat model: the archive is hostile. It may try to escape the extraction root,
 * create symlinks that redirect later writes, exhaust memory or disk, or hide
 * entries behind pax/GNU extensions. Every one of those is a rejection, not a
 * best-effort mitigation.
 *
 * Design choices:
 *   - Only regular files and directories are ever created. Symlinks, hardlinks,
 *     devices, FIFOs, sockets and volume labels are rejected outright.
 *   - pax extended headers are honoured for `path` only (real repositories have
 *     paths longer than the 100-byte USTAR field). `linkpath` is a rejection.
 *   - Decompression is capped as it streams, so a compression bomb is stopped
 *     while inflating, not after.
 *   - The destination must be a fresh, empty directory. On any rejection the
 *     directory is removed, so a failed intake never leaves a partial tree.
 */

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const BLOCK_SIZE = 512;
const ZERO_BLOCK = Buffer.alloc(BLOCK_SIZE);

const DEFAULT_LIMITS = Object.freeze({
  /** Compressed bytes accepted from the caller. */
  maxCompressedBytes: 25 * 1024 * 1024,
  /** Total regular-file bytes written to disk. */
  maxExtractedBytes: 150 * 1024 * 1024,
  /** Hard cap on tar entries (files + directories + extensions). */
  maxEntries: 20000,
  /** Hard cap on regular files specifically. */
  maxFiles: 20000,
  /** Path segment count, e.g. a/b/c.js is depth 3. */
  maxPathDepth: 32,
  /** Characters in the full entry path. */
  maxPathLength: 1024,
});

/** Reasons an archive is refused. Codes are stable; callers may branch on them. */
const REJECT = Object.freeze({
  COMPRESSED_SIZE_EXCEEDED: 'COMPRESSED_SIZE_EXCEEDED',
  EXTRACTED_SIZE_EXCEEDED: 'EXTRACTED_SIZE_EXCEEDED',
  ENTRY_LIMIT_EXCEEDED: 'ENTRY_LIMIT_EXCEEDED',
  FILE_LIMIT_EXCEEDED: 'FILE_LIMIT_EXCEEDED',
  PATH_DEPTH_EXCEEDED: 'PATH_DEPTH_EXCEEDED',
  PATH_LENGTH_EXCEEDED: 'PATH_LENGTH_EXCEEDED',
  ABSOLUTE_PATH: 'ABSOLUTE_PATH',
  PATH_TRAVERSAL: 'PATH_TRAVERSAL',
  BACKSLASH_IN_PATH: 'BACKSLASH_IN_PATH',
  EMPTY_ENTRY_NAME: 'EMPTY_ENTRY_NAME',
  DUPLICATE_ENTRY: 'DUPLICATE_ENTRY',
  PATH_ESCAPES_ROOT: 'PATH_ESCAPES_ROOT',
  UNSUPPORTED_ENTRY_TYPE: 'UNSUPPORTED_ENTRY_TYPE',
  SYMLINK_REJECTED: 'SYMLINK_REJECTED',
  HARDLINK_REJECTED: 'HARDLINK_REJECTED',
  DEVICE_REJECTED: 'DEVICE_REJECTED',
  FIFO_REJECTED: 'FIFO_REJECTED',
  INVALID_GZIP: 'INVALID_GZIP',
  INVALID_TAR: 'INVALID_TAR',
  INVALID_CHECKSUM: 'INVALID_CHECKSUM',
  INVALID_SIZE_FIELD: 'INVALID_SIZE_FIELD',
  DEST_NOT_EMPTY: 'DEST_NOT_EMPTY',
  FILESYSTEM_ERROR: 'FILESYSTEM_ERROR',
});

class ArchiveRejected extends Error {
  constructor(code, detail) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'ArchiveRejected';
    this.code = code;
    this.detail = detail || null;
  }
}

function reject(code, detail) {
  throw new ArchiveRejected(code, detail);
}

/** Read a NUL-terminated (or full) field as UTF-8. */
function readField(buf) {
  const end = buf.indexOf(0);
  const slice = end === -1 ? buf : buf.subarray(0, end);
  return slice.toString('utf8');
}

/** Parse a USTAR octal numeric field. Returns NaN when the field is malformed. */
function parseOctalField(buf) {
  let digits = '';
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 0 || b === 0x20) {
      if (digits) break;
      continue;
    }
    digits += String.fromCharCode(b);
  }
  if (digits === '') return 0;
  if (!/^[0-7]+$/.test(digits)) return NaN;
  return parseInt(digits, 8);
}

/** Both unsigned and signed checksum variants are in the wild; accept either. */
function checksumMatches(header) {
  const stored = parseOctalField(header.subarray(148, 156));
  if (!Number.isFinite(stored)) return false;
  let unsigned = 0;
  let signed = 0;
  for (let i = 0; i < BLOCK_SIZE; i++) {
    const byte = i >= 148 && i < 156 ? 0x20 : header[i];
    unsigned += byte;
    signed += byte > 127 ? byte - 256 : byte;
  }
  return stored === unsigned || stored === signed;
}

/**
 * Validate an entry name and split it into safe segments.
 * Rejects absolute paths, Windows drive letters, backslashes and any `..`.
 */
function safeSegments(rawName) {
  const name = readField(Buffer.from(rawName, 'utf8'));
  if (!name) reject(REJECT.EMPTY_ENTRY_NAME);
  if (name.includes('\\')) reject(REJECT.BACKSLASH_IN_PATH, name);
  if (name.startsWith('/')) reject(REJECT.ABSOLUTE_PATH, name);
  if (/^[A-Za-z]:/.test(name)) reject(REJECT.ABSOLUTE_PATH, name);

  const segments = name.split('/').filter((s) => s !== '' && s !== '.');
  if (segments.length === 0) reject(REJECT.EMPTY_ENTRY_NAME, name);
  for (const segment of segments) {
    if (segment === '..') reject(REJECT.PATH_TRAVERSAL, name);
    // On Windows a segment like "C:evil" is parsed as a drive-relative path, so
    // it can resolve outside the root even though it contains no "..".
    if (segment.includes(':')) reject(REJECT.PATH_ESCAPES_ROOT, name);
  }
  return { name, segments };
}

/** True when `target` is the root itself or lives strictly inside it. */
function isInside(root, target) {
  const r = path.resolve(root);
  const t = path.resolve(target);
  if (t === r) return true;
  return t.startsWith(r + path.sep);
}

/** Parse a pax extended header payload into a key/value map. */
function parsePaxRecords(data) {
  const records = {};
  let offset = 0;
  while (offset < data.length) {
    const space = data.indexOf(0x20, offset);
    if (space === -1) break;
    const length = parseInt(data.toString('ascii', offset, space), 10);
    if (!Number.isFinite(length) || length <= 0 || offset + length > data.length) break;
    const record = data.toString('utf8', offset, offset + length);
    const eq = record.indexOf('=');
    if (eq !== -1) {
      const keyStart = record.indexOf(' ') + 1;
      const key = record.slice(keyStart, eq);
      records[key] = record.slice(eq + 1).replace(/\n$/, '');
    }
    offset += length;
  }
  return records;
}

/**
 * Gunzip with a streaming cap. A compression bomb is aborted during inflation.
 */
function gunzipCapped(buffer, maxBytes) {
  return new Promise((resolve, rejectPromise) => {
    const gunzip = zlib.createGunzip();
    const chunks = [];
    let total = 0;
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      gunzip.destroy();
      rejectPromise(err);
    };

    gunzip.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        fail(new ArchiveRejected(REJECT.EXTRACTED_SIZE_EXCEEDED, `> ${maxBytes} decompressed bytes`));
        return;
      }
      chunks.push(chunk);
    });
    gunzip.on('error', (err) => fail(new ArchiveRejected(REJECT.INVALID_GZIP, err.message)));
    gunzip.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    gunzip.end(buffer);
  });
}

/**
 * Extract an untrusted gzip+tar archive into a fresh directory.
 *
 * @param {Buffer} archiveBuffer compressed archive bytes
 * @param {string} destDir directory to create and extract into; must not exist or be empty
 * @param {object} [options] limit overrides
 * @returns {Promise<{ files: number, directories: number, bytes: number, paths: string[] }>}
 * @throws {ArchiveRejected} on any violation; destDir is removed first
 */
async function extractArchive(archiveBuffer, destDir, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...options };
  const root = path.resolve(destDir);

  if (!Buffer.isBuffer(archiveBuffer)) {
    reject(REJECT.INVALID_TAR, 'archiveBuffer must be a Buffer');
  }
  if (archiveBuffer.length > limits.maxCompressedBytes) {
    reject(REJECT.COMPRESSED_SIZE_EXCEEDED, `${archiveBuffer.length} > ${limits.maxCompressedBytes}`);
  }

  // The destination must not already hold data from a previous job.
  if (fs.existsSync(root)) {
    let entries;
    try {
      entries = fs.readdirSync(root);
    } catch (err) {
      reject(REJECT.FILESYSTEM_ERROR, err.message);
    }
    if (entries.length > 0) reject(REJECT.DEST_NOT_EMPTY, root);
  } else {
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  }

  const headerAllowance = (limits.maxEntries + 2) * BLOCK_SIZE;
  const decompressedCap = limits.maxExtractedBytes + headerAllowance + BLOCK_SIZE;

  let decompressed;
  try {
    decompressed = await gunzipCapped(archiveBuffer, decompressedCap);
  } catch (err) {
    cleanup(root);
    throw err;
  }

  const stats = { files: 0, directories: 0, bytes: 0, paths: [] };
  const seen = new Set();
  let offset = 0;
  let entryCount = 0;
  let writtenBytes = 0;
  let pendingPax = null;
  let pendingLongName = null;

  try {
    while (offset + BLOCK_SIZE <= decompressed.length) {
      const header = decompressed.subarray(offset, offset + BLOCK_SIZE);

      // Two zero blocks terminate the archive; one is enough to stop reading.
      if (header.equals(ZERO_BLOCK)) break;

      if (!checksumMatches(header)) {
        reject(REJECT.INVALID_CHECKSUM, `at offset ${offset}`);
      }

      let name = readField(header.subarray(0, 100));
      const prefix = readField(header.subarray(345, 500));
      if (prefix) name = `${prefix}/${name}`;

      const size = parseOctalField(header.subarray(124, 136));
      if (!Number.isFinite(size) || size < 0) {
        reject(REJECT.INVALID_SIZE_FIELD, `at ${name || offset}`);
      }

      const typeFlagByte = header[156];
      const typeFlag = typeFlagByte === 0 ? '0' : String.fromCharCode(typeFlagByte);

      const contentStart = offset + BLOCK_SIZE;
      const contentBlocks = Math.ceil(size / BLOCK_SIZE) * BLOCK_SIZE;
      const contentEnd = contentStart + contentBlocks;
      // A truncated archive must be refused, not partially written.
      if (contentEnd > decompressed.length) {
        reject(REJECT.INVALID_TAR, `entry '${name}' extends past end of archive`);
      }

      const content = decompressed.subarray(contentStart, contentStart + size);

      // Extension headers mutate the NEXT entry, they are not file entries.
      if (typeFlag === 'x') {
        pendingPax = parsePaxRecords(content);
        offset = contentEnd;
        continue;
      }
      if (typeFlag === 'L') {
        pendingLongName = readField(content);
        offset = contentEnd;
        continue;
      }

      entryCount += 1;
      if (entryCount > limits.maxEntries) {
        reject(REJECT.ENTRY_LIMIT_EXCEEDED, `> ${limits.maxEntries}`);
      }

      if (pendingPax) {
        if (pendingPax.linkpath !== undefined) reject(REJECT.SYMLINK_REJECTED, pendingPax.linkpath);
        if (pendingPax.path !== undefined) name = pendingPax.path;
        pendingPax = null;
      }
      if (pendingLongName !== null) {
        name = pendingLongName;
        pendingLongName = null;
      }

      const { name: entryName, segments } = safeSegments(name);
      if (entryName.length > limits.maxPathLength) {
        reject(REJECT.PATH_LENGTH_EXCEEDED, `${entryName.length} > ${limits.maxPathLength}`);
      }
      if (segments.length > limits.maxPathDepth) {
        reject(REJECT.PATH_DEPTH_EXCEEDED, `${segments.length} > ${limits.maxPathDepth}`);
      }

      const target = path.resolve(root, ...segments);
      if (!isInside(root, target)) {
        reject(REJECT.PATH_ESCAPES_ROOT, entryName);
      }

      const key = segments.join('/');
      if (seen.has(key)) reject(REJECT.DUPLICATE_ENTRY, entryName);
      seen.add(key);

      if (typeFlag === '5') {
        mkdirp(path.dirname(target));
        mkdirp(target);
        stats.directories += 1;
      } else if (typeFlag === '0') {
        stats.files += 1;
        if (stats.files > limits.maxFiles) {
          reject(REJECT.FILE_LIMIT_EXCEEDED, `> ${limits.maxFiles}`);
        }
        writtenBytes += size;
        if (writtenBytes > limits.maxExtractedBytes) {
          reject(REJECT.EXTRACTED_SIZE_EXCEEDED, `${writtenBytes} > ${limits.maxExtractedBytes}`);
        }
        mkdirp(path.dirname(target));
        try {
          fs.writeFileSync(target, content, { mode: 0o600, flag: 'wx' });
        } catch (err) {
          reject(REJECT.FILESYSTEM_ERROR, `${entryName}: ${err.message}`);
        }
        stats.bytes += content.length;
      } else if (typeFlag === '2') {
        reject(REJECT.SYMLINK_REJECTED, entryName);
      } else if (typeFlag === '1') {
        reject(REJECT.HARDLINK_REJECTED, entryName);
      } else if (typeFlag === '3' || typeFlag === '4') {
        reject(REJECT.DEVICE_REJECTED, entryName);
      } else if (typeFlag === '6') {
        reject(REJECT.FIFO_REJECTED, entryName);
      } else {
        reject(REJECT.UNSUPPORTED_ENTRY_TYPE, `typeflag '${typeFlag}' at ${entryName}`);
      }

      stats.paths.push(key);
      offset = contentEnd;
    }
  } catch (err) {
    cleanup(root);
    throw err;
  }

  return stats;
}

function mkdirp(dir) {
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (err) {
    reject(REJECT.FILESYSTEM_ERROR, err.message);
  }
}

function cleanup(root) {
  try {
    fs.rmSync(root, { recursive: true, force: true });
  } catch {
    // Cleanup is best-effort by contract; a failure here must not mask the
    // original rejection.
  }
}

module.exports = {
  extractArchive,
  ArchiveRejected,
  REJECT,
  DEFAULT_LIMITS,
  // Exported for focused unit tests.
  _internal: { safeSegments, parseOctalField, checksumMatches, parsePaxRecords, isInside },
};
