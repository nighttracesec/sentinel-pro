import fs from 'fs';
import os from 'os';
import path from 'path';
import { buildRepositoryScanEnvelope } from './repository-scan-envelope.js';

const HEARTBEAT_MS = 30_000;
const SCAN_DEPTH = 5;

/**
 * Process one hosted repository scan (P0-7).
 *
 * Contract:
 *   - the uploaded archive is untrusted; extraction is delegated to the secure
 *     extractor (packages/worker/core/intake/secure-archive.js);
 *   - a rejected archive is a FAILED scan with a reason, never a silent success;
 *   - the archive object and the temp workspace are destroyed on EVERY terminal
 *     path (COMPLETED, FAILED, rejected, crash) in the `finally` block;
 *   - terminal writes are lease-guarded by the queue RPC, so a worker that lost
 *     authority cannot overwrite a cancelled/reassigned scan.
 */
export async function processRepositoryScan({
  queue,
  extractArchive,
  scanDirectory,
  log = console.log,
  error = console.error,
}) {
  const scan = await queue.dequeue();
  if (!scan) return false;

  const scanId = scan.id;
  const lease = scan.worker_lease;
  const archiveKey = scan.archive_key;
  const commitSha = scan.commit_sha;
  const prefix = `[REPO-SCAN ${scanId}]`;

  let heartbeat = null;
  let workDir = null;
  // Only delete the uploaded archive once we have successfully written a
  // terminal state. Deleting unconditionally (the previous behaviour) meant a
  // worker that had lost authority — cancelled row, or re-queued and re-claimed
  // by another worker — still removed the Storage object, so the new owner's
  // download failed and it recorded a bogus FAILED. A retained archive is
  // recoverable by the orphan reaper; a deleted one is not.
  let terminalWriteSucceeded = false;

  try {
    if (!archiveKey) {
      await queue.complete(scanId, lease, 'FAILED', null, 'Missing archive key.');
      return true;
    }

    heartbeat = setInterval(() => {
      queue.heartbeat(scanId, lease).catch((e) => error(`${prefix} heartbeat failed:`, e.message));
    }, HEARTBEAT_MS);

    const archive = await queue.downloadArchive(archiveKey);
    if (!archive) throw new Error('Archive download failed.');

    workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-repo-scan-'));
    const extractDir = path.join(workDir, 'src');
    fs.mkdirSync(extractDir);

    try {
      // MUST be awaited. extractArchive is async: without the await it yields at
      // its first streaming-gunzip checkpoint, scanDirectory runs on a still-empty
      // directory, and the scan is reported COMPLETED with zero files — a false
      // CLEAN verdict for every upload. A rejected archive also escaped the
      // catch below as an unhandled rejection, which kills the worker process.
      await extractArchive(archive, extractDir);
    } catch (e) {
      const reason = (e && (e.code || e.message)) || 'invalid archive';
      terminalWriteSucceeded = await queue.complete(scanId, lease, 'FAILED', null, `Archive rejected: ${reason}`);
      return true;
    }

    const results = await scanDirectory(extractDir, commitSha || scanId, SCAN_DEPTH, {
      mode: 'cloud',
      profile: 'DEFAULT',
      scanType: 'BASELINE',
    });

    const envelope = buildRepositoryScanEnvelope({ scanId, scanResults: results });
    // complete() returns false when the lease guard rejects the write or the RPC
    // errors. Logging COMPLETED regardless hid rejected completions: the row
    // stayed PROCESSING with an expired lease and the caller polled forever.
    const written = await queue.complete(scanId, lease, 'COMPLETED', envelope, null);
    terminalWriteSucceeded = written;
    if (!written) {
      error(`${prefix} COMPLETED write was rejected by the lease guard; row may be stuck PROCESSING`);
    } else {
      log(`${prefix} COMPLETED`);
    }
    return true;
  } catch (err) {
    error(`${prefix} FAILED:`, (err && err.message) || err);
    const owns = await queue.isProcessing(scanId, lease).catch(() => false);
    if (owns) {
      try {
        terminalWriteSucceeded = await queue.complete(scanId, lease, 'FAILED', null, (err && err.message) || 'Unknown error');
      } catch (e) {
        error(`${prefix} failed to record failure:`, e.message);
      }
    }
    return true;
  } finally {
    if (heartbeat) clearInterval(heartbeat);
    if (workDir) {
      try {
        fs.rmSync(workDir, { recursive: true, force: true });
      } catch (e) {
        error(`${prefix} temp cleanup failed:`, e.message);
      }
    }
    if (terminalWriteSucceeded) {
      try {
        await queue.deleteArchive(archiveKey);
      } catch (e) {
        error(`${prefix} archive cleanup failed:`, e.message);
      }
    } else {
      log(`${prefix} archive retained (no terminal write); orphan reaper will collect it`);
    }
  }
}
