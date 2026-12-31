import { describe, it, expect } from 'vitest';
import { createScanQueue } from './remote_scan_queue';

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('createScanQueue', () => {
  it('runs jobs and resolves their values', async () => {
    const queue = createScanQueue({ concurrency: 2 });
    const a = await queue.run(() => Promise.resolve(1));
    const b = await queue.run(() => Promise.resolve('x'));
    expect(a).toEqual({ ok: true, value: 1 });
    expect(b).toEqual({ ok: true, value: 'x' });
  });

  it('runs multiple jobs with FIFO ordering', async () => {
    const queue = createScanQueue({ concurrency: 1 });
    const order: number[] = [];
    const jobs = [1, 2, 3, 4].map((n) =>
      queue.run(async () => {
        order.push(n);
        await delay(1);
        return n;
      }),
    );
    const results = await Promise.all(jobs);
    expect(results.map((r) => (r.ok ? r.value : null))).toEqual([1, 2, 3, 4]);
    expect(order).toEqual([1, 2, 3, 4]);
  });

  it('never exceeds the concurrency limit', async () => {
    const queue = createScanQueue({ concurrency: 2 });
    let active = 0;
    let peak = 0;
    const job = async (n: number) => {
      active += 1;
      peak = Math.max(peak, active);
      await delay(5);
      active -= 1;
      return n;
    };
    const results = await Promise.all([1, 2, 3, 4, 5, 6].map((n) => queue.run(() => job(n))));
    expect(peak).toBeLessThanOrEqual(2);
    expect(results).toHaveLength(6);
    expect(results.every((r) => r.ok)).toBe(true);
  });

  it('reports active and waiting counters', async () => {
    const queue = createScanQueue({ concurrency: 1, maxDepth: 4 });
    const slow = queue.run(async () => {
      await delay(30);
      return 'done';
    });
    await delay(1);
    const waiting = queue.run(() => Promise.resolve('w'));
    expect(queue.active).toBe(1);
    expect(queue.waiting).toBe(1);
    await Promise.all([slow, waiting]);
    expect(queue.active).toBe(0);
    expect(queue.waiting).toBe(0);
  });

  it('rejects with busy when the queue is at max depth', async () => {
    const queue = createScanQueue({ concurrency: 1, maxDepth: 1 });

    let releaseBlocker: (() => void) | undefined;
    const blockerGate = new Promise<void>((resolve) => {
      releaseBlocker = resolve;
    });
    const blocker = queue.run(async () => {
      await blockerGate;
      return 'blocker';
    });

    let releaseQueued: (() => void) | undefined;
    const queuedGate = new Promise<void>((resolve) => {
      releaseQueued = resolve;
    });
    const queued = queue.run(async () => {
      await queuedGate;
      return 'queued';
    });

    await Promise.resolve();
    expect(queue.active).toBe(1);
    expect(queue.waiting).toBe(1);

    const overflow = await queue.run(() => Promise.resolve('overflow'));
    expect(overflow).toEqual({ ok: false, reason: 'busy' });

    releaseBlocker!();
    releaseQueued!();
    await Promise.all([blocker, queued]);
  });

  it('rejects with busy immediately when maxDepth is zero', async () => {
    const queue = createScanQueue({ maxDepth: 0 });
    const r = await queue.run(() => Promise.resolve(1));
    expect(r).toEqual({ ok: false, reason: 'busy' });
  });

  it('times out a job that exceeds the timeout and keeps the pool responsive', async () => {
    const queue = createScanQueue({ concurrency: 1, timeoutMs: 40 });
    const timedOut = await queue.run(
      () =>
        new Promise<string>((resolve) => {
          setTimeout(() => resolve('late'), 200);
        }),
    );
    expect(timedOut).toEqual({ ok: false, reason: 'timeout' });
    const next = await queue.run(() => Promise.resolve('next'));
    expect(next).toEqual({ ok: true, value: 'next' });
  });

  it('treats a rejecting job as a failed run without breaking the pool', async () => {
    const queue = createScanQueue({ concurrency: 1 });
    const failed = await queue.run(async () => {
      throw new Error('boom');
    });
    expect(failed.ok).toBe(false);
    const next = await queue.run(() => Promise.resolve(42));
    expect(next).toEqual({ ok: true, value: 42 });
  });
});
