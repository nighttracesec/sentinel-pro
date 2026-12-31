export interface ScanQueueOptions {
  maxDepth?: number;
  concurrency?: number;
  timeoutMs?: number;
}

export type ScanQueueRunResult<T> =
  | { ok: true; value: T }
  | { ok: false; reason: 'busy' }
  | { ok: false; reason: 'timeout' };

export interface ScanQueue {
  run<T>(job: () => Promise<T>): Promise<ScanQueueRunResult<T>>;
  readonly active: number;
  readonly waiting: number;
}

interface Waiter {
  job: () => Promise<unknown>;
  resolve: (r: ScanQueueRunResult<unknown>) => void;
}

export function createScanQueue(opts: ScanQueueOptions = {}): ScanQueue {
  const maxDepth = opts.maxDepth ?? 16;
  const concurrency = opts.concurrency ?? 4;
  const timeoutMs = opts.timeoutMs ?? 20000;

  const queue: Waiter[] = [];
  let activeCount = 0;

  function pump(): void {
    while (activeCount < concurrency && queue.length > 0) {
      const waiter = queue.shift() as Waiter;
      activeCount += 1;
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        activeCount -= 1;
        waiter.resolve({ ok: false, reason: 'timeout' });
        pump();
      }, timeoutMs);
      Promise.resolve()
        .then(waiter.job)
        .then(
          (value) => {
            clearTimeout(timer);
            if (settled) return;
            settled = true;
            activeCount -= 1;
            waiter.resolve({ ok: true, value });
            pump();
          },
          () => {
            clearTimeout(timer);
            if (settled) return;
            settled = true;
            activeCount -= 1;
            waiter.resolve({ ok: false, reason: 'timeout' });
            pump();
          },
        );
    }
  }

  function run<T>(job: () => Promise<T>): Promise<ScanQueueRunResult<T>> {
    if (queue.length >= maxDepth) {
      return Promise.resolve({ ok: false, reason: 'busy' });
    }
    return new Promise((resolve) => {
      queue.push({
        job: job as () => Promise<unknown>,
        resolve: resolve as (r: ScanQueueRunResult<unknown>) => void,
      });
      pump();
    });
  }

  return {
    run,
    get active() {
      return activeCount;
    },
    get waiting() {
      return queue.length;
    },
  };
}
