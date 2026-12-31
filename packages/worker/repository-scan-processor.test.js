import { test } from 'node:test';
import assert from 'node:assert/strict';
import { processRepositoryScan } from './repository-scan-processor.js';

const baseScan = { id: 's1', worker_lease: 'lease-1', archive_key: 'o/s1.tar.gz', commit_sha: 'abc1234' };

function makeQueue(scan, opts = {}) {
  const calls = { complete: [], heartbeat: 0, deleted: [], downloads: [] };
  return {
    calls,
    async dequeue() {
      return scan;
    },
    async heartbeat() {
      calls.heartbeat++;
      return true;
    },
    async complete(scanId, lease, status, result, errorMessage) {
      calls.complete.push({ scanId, lease, status, result, errorMessage });
      return true;
    },
    async isProcessing() {
      return true;
    },
    async downloadArchive(key) {
      calls.downloads.push(key);
      return opts.archiveMissing ? null : Buffer.from('x');
    },
    async deleteArchive(key) {
      if (key) calls.deleted.push(key);
    },
  };
}

test('returns false when nothing is claimable', async () => {
  const queue = makeQueue(null);
  assert.equal(await processRepositoryScan({ queue, async extractArchive() {}, async scanDirectory() {} }), false);
});

test('propagates a claim failure instead of reporting an empty queue', async () => {
  // A worker whose key is not service_role cannot claim. That used to return
  // null and read as "queue empty", which left scans in PENDING indefinitely
  // with no log line anywhere. The processor must surface it so the caller
  // logs the real reason.
  const queue = makeQueue(null);
  queue.dequeue = async () => {
    const err = new Error('claim_repository_scan failed: permission denied for function claim_repository_scan');
    err.code = 'REPO_SCAN_CLAIM_FAILED';
    throw err;
  };
  await assert.rejects(
    () => processRepositoryScan({ queue, async extractArchive() {}, async scanDirectory() {} }),
    /permission denied for function claim_repository_scan/,
  );
});

test('success: extracts, scans, completes with envelope, deletes archive', async () => {
  const queue = makeQueue(baseScan);
  let extractCalls = 0;
  let scanCalls = 0;
  const order = [];

  const ok = await processRepositoryScan({
    queue,
    // Real extractArchive is async and yields mid-stream. A synchronous stub
    // cannot catch a missing await, so this stub resolves on a later tick and
    // the assertion below pins the ordering.
    async extractArchive(buf, dir) {
      order.push('extract:start');
      await new Promise((r) => setImmediate(r));
      assert.ok(buf.equals(Buffer.from('x')));
      assert.ok(dir.length > 0);
      extractCalls++;
      order.push('extract:end');
    },
    async scanDirectory(dir, hash, depth, options) {
      scanCalls++;
      order.push('scan');
      assert.equal(hash, 'abc1234');
      assert.equal(depth, 5);
      assert.equal(options.mode, 'cloud');
      return { filesScanned: 3, threats: 1, rawAlerts: [{ severity: 'HIGH' }] };
    },
    log() {},
    error() {},
  });

  assert.equal(ok, true);
  assert.equal(extractCalls, 1);
  assert.equal(scanCalls, 1);
  assert.deepEqual(
    order,
    ['extract:start', 'extract:end', 'scan'],
    'scanDirectory must not run until extractArchive has fully resolved',
  );
  assert.equal(queue.calls.complete.length, 1);
  assert.equal(queue.calls.complete[0].status, 'COMPLETED');
  assert.equal(queue.calls.complete[0].result.scanId, 's1');
  assert.equal(queue.calls.complete[0].result.status, 'COMPLETED');
  assert.deepEqual(queue.calls.deleted, ['o/s1.tar.gz']);
});

test('rejected archive -> FAILED with the reason, archive still deleted', async () => {
  const queue = makeQueue(baseScan);
  let scanCalls = 0;
  const ok = await processRepositoryScan({
    queue,
    // Rejects asynchronously, like the real extractor. A synchronous throw
    // would be caught either way and would never prove the rejection path
    // handles a rejected promise.
    async extractArchive() {
      const err = new Error('nope');
      err.code = 'PATH_TRAVERSAL';
      throw err;
    },
    async scanDirectory() {
      scanCalls++;
      throw new Error('must not run');
    },
    log() {},
    error() {},
  });

  assert.equal(ok, true);
  assert.equal(scanCalls, 0);
  assert.equal(queue.calls.complete[0].status, 'FAILED');
  assert.match(queue.calls.complete[0].errorMessage, /Archive rejected: PATH_TRAVERSAL/);
  assert.deepEqual(queue.calls.deleted, ['o/s1.tar.gz']);
});

test('scan failure -> FAILED, archive deleted', async () => {
  const queue = makeQueue(baseScan);
  await processRepositoryScan({
    queue,
    async extractArchive() {},
    async scanDirectory() {
      throw new Error('engine exploded');
    },
    log() {},
    error() {},
  });

  assert.equal(queue.calls.complete[0].status, 'FAILED');
  assert.match(queue.calls.complete[0].errorMessage, /engine exploded/);
  assert.deepEqual(queue.calls.deleted, ['o/s1.tar.gz']);
});

test('missing archive key -> FAILED', async () => {
  const queue = makeQueue({ ...baseScan, archive_key: null });
  await processRepositoryScan({ queue, async extractArchive() {}, async scanDirectory() {}, log() {}, error() {} });
  assert.equal(queue.calls.complete[0].status, 'FAILED');
  assert.deepEqual(queue.calls.deleted, []);
});

test('download failure -> FAILED and cleanup attempted', async () => {
  const queue = makeQueue(baseScan, { archiveMissing: true });
  await processRepositoryScan({ queue, async extractArchive() {}, async scanDirectory() {}, log() {}, error() {} });
  assert.equal(queue.calls.complete[0].status, 'FAILED');
  assert.deepEqual(queue.calls.deleted, ['o/s1.tar.gz']);
});
