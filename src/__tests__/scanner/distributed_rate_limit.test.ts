import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  createDistributedRateLimiter,
  type RateLimitStore,
} from '@/lib/scanner/distributed_rate_limit';

/** In-memory stand-in for the Postgres-backed shared counter. */
function memoryStore(): RateLimitStore & { calls: Array<{ key: string; limit: number }> } {
  const windows = new Map<string, number[]>();
  const calls: Array<{ key: string; limit: number }> = [];
  return {
    calls,
    async consume(key, limit, windowMs) {
      calls.push({ key, limit });
      const now = Date.now();
      const cutoff = now - windowMs;
      const hits = (windows.get(key) ?? []).filter((t) => t > cutoff);
      if (hits.length >= limit) {
        const oldest = hits[0];
        windows.set(key, hits);
        return { allowed: false, retryAfterMs: Math.max(0, oldest + windowMs - now) };
      }
      hits.push(now);
      windows.set(key, hits);
      return { allowed: true, retryAfterMs: 0 };
    },
  };
}

describe('distributed rate limiter', () => {
  beforeEach(() => {
    vi.useRealTimers();
  });

  it('allows up to the limit and then denies', async () => {
    const store = memoryStore();
    const limiter = createDistributedRateLimiter({ name: 't1', limit: 3, windowMs: 60_000, store });

    for (let i = 0; i < 3; i++) {
      expect((await limiter.check('subject')).allowed).toBe(true);
    }
    expect((await limiter.check('subject')).allowed).toBe(false);
  });

  it('counts a burst spread across instances against one shared window', async () => {
    // The whole point: two "instances" with their own module memory would each
    // grant the full limit. Sharing the store makes the ceiling exact.
    const store = memoryStore();
    const instanceA = createDistributedRateLimiter({ name: 't2', limit: 2, windowMs: 60_000, store });
    const instanceB = createDistributedRateLimiter({ name: 't2', limit: 2, windowMs: 60_000, store });

    expect((await instanceA.check('subject')).allowed).toBe(true);
    expect((await instanceB.check('subject')).allowed).toBe(true);
    // Third request, whichever instance it lands on, is over the limit.
    expect((await instanceA.check('subject')).allowed).toBe(false);
    expect((await instanceB.check('subject')).allowed).toBe(false);
  });

  it('keeps subjects independent', async () => {
    const store = memoryStore();
    const limiter = createDistributedRateLimiter({ name: 't3', limit: 1, windowMs: 60_000, store });

    expect((await limiter.check('alice')).allowed).toBe(true);
    expect((await limiter.check('alice')).allowed).toBe(false);
    // Bob must not inherit Alice's window.
    expect((await limiter.check('bob')).allowed).toBe(true);
  });

  it('namespaces the key so two limiters cannot share a window', async () => {
    const store = memoryStore();
    const scans = createDistributedRateLimiter({ name: 'scans', limit: 5, windowMs: 60_000, store });
    const uploads = createDistributedRateLimiter({ name: 'uploads', limit: 5, windowMs: 60_000, store });

    await scans.check('subject');
    await uploads.check('subject');
    expect(store.calls[0].key).toBe('scans:subject');
    expect(store.calls[1].key).toBe('uploads:subject');
  });

  it('reports a retry hint derived from the shared window', async () => {
    const store = memoryStore();
    const limiter = createDistributedRateLimiter({ name: 't4', limit: 1, windowMs: 60_000, store });

    await limiter.check('subject');
    const denied = await limiter.check('subject');
    expect(denied.allowed).toBe(false);
    // Must be a usable value for a Retry-After header, not 0 or undefined.
    expect(denied.retryAfterSeconds).toBeGreaterThan(0);
    expect(denied.retryAfterSeconds).toBeLessThanOrEqual(60);
  });

  it('fails closed by default when the shared store is unavailable', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const failing: RateLimitStore = {
      async consume() {
        throw new Error('database unavailable');
      },
    };
    const limiter = createDistributedRateLimiter({ name: 't5', limit: 1, windowMs: 60_000, store: failing });

    // Default failMode is 'closed': an unavailable shared counter must never
    // admit traffic. The decision is marked degraded so the caller can answer
    // 503 (control unavailable) rather than 429 (over the limit).
    const first = await limiter.check('subject');
    expect(first.allowed).toBe(false);
    expect(first.degraded).toBe(true);
    expect(first.retryAfterSeconds).toBeGreaterThan(0);
    expect((await limiter.check('subject')).allowed).toBe(false);
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
  });

  it('fails open only when explicitly configured to', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const failing: RateLimitStore = {
      async consume() {
        throw new Error('database unavailable');
      },
    };
    const limiter = createDistributedRateLimiter({
      name: 't5b',
      limit: 1,
      windowMs: 60_000,
      store: failing,
      failMode: 'open',
    });

    // Availability-first is opt-in: the request is admitted (degraded), and the
    // per-instance window in front of the store still limits.
    const first = await limiter.check('subject');
    expect(first.allowed).toBe(true);
    expect(first.degraded).toBe(true);
    expect((await limiter.check('subject')).allowed).toBe(false);
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
  });

  it('does not mark a healthy decision degraded', async () => {
    const store = memoryStore();
    const limiter = createDistributedRateLimiter({ name: 't5c', limit: 3, windowMs: 60_000, store });

    const decision = await limiter.check('subject');
    expect(decision.allowed).toBe(true);
    expect(decision.degraded).toBeUndefined();
  });

  it('does not call the store when the local window already denies', async () => {
    const store = memoryStore();
    const limiter = createDistributedRateLimiter({ name: 't6', limit: 1, windowMs: 60_000, store });

    await limiter.check('subject');
    const callsAfterFirst = store.calls.length;
    await limiter.check('subject');
    // A saturated subject costs no database traffic at all.
    expect(store.calls.length).toBe(callsAfterFirst);
  });

  it('clears the local window on reset but leaves the shared counter alone', async () => {
    const store = memoryStore();
    const limiter = createDistributedRateLimiter({ name: 't7', limit: 1, windowMs: 60_000, store });

    await limiter.check('subject');
    expect((await limiter.check('subject')).allowed).toBe(false);

    limiter.reset();
    // The local gate is open again...
    const afterReset = await limiter.check('subject');
    // ...but the shared window still has the hit, so the ceiling holds.
    expect(afterReset.allowed).toBe(false);
  });

  it('admits exactly the limit across concurrent instances on one shared window', async () => {
    // Atomicity regression: a burst spread across many "instances" (each with its
    // own module memory, so the local window never blocks a single request) must
    // not jointly exceed the shared ceiling. The SQL side enforces this with an
    // advisory lock; this pins the limiter-level contract.
    const store = memoryStore();
    const ceiling = 4;
    const instances = Array.from({ length: 10 }, () =>
      createDistributedRateLimiter({ name: 't8', limit: ceiling, windowMs: 60_000, store }),
    );

    const decisions = await Promise.all(instances.map((limiter) => limiter.check('subject')));
    const allowed = decisions.filter((decision) => decision.allowed).length;
    expect(allowed).toBe(ceiling);
  });
});