import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createSlidingWindowLimiter } from './sliding_window';

describe('createSlidingWindowLimiter', () => {
  const limiter = createSlidingWindowLimiter({ limit: 3, windowMs: 1000 });

  beforeEach(() => limiter.reset());
  afterEach(() => vi.useRealTimers());

  it('allows requests up to the limit', () => {
    const first = limiter.check('a');
    expect(first.allowed).toBe(true);
    expect(first.retryAfterSeconds).toBe(0);
    expect(limiter.check('a').allowed).toBe(true);
    expect(limiter.check('a').allowed).toBe(true);
  });

  it('blocks once the window is full, reporting ceil(windowMs/1000) retry-after', () => {
    limiter.check('a');
    limiter.check('a');
    limiter.check('a');
    expect(limiter.check('a')).toEqual({ allowed: false, retryAfterSeconds: 1 });
  });

  it('keys are independent', () => {
    limiter.check('a');
    limiter.check('a');
    limiter.check('a');
    expect(limiter.check('b').allowed).toBe(true);
    expect(limiter.check('a').allowed).toBe(false);
  });

  it('reset clears every window', () => {
    limiter.check('a');
    limiter.check('a');
    limiter.check('a');
    expect(limiter.check('a').allowed).toBe(false);
    limiter.reset();
    expect(limiter.check('a').allowed).toBe(true);
  });

  it('timestamps older than the window fall out and a blocked key opens again', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_000_000_000_000);
    const l = createSlidingWindowLimiter({ limit: 3, windowMs: 60_000 });
    l.check('k');
    l.check('k');
    l.check('k');
    expect(l.check('k').allowed).toBe(false);
    vi.setSystemTime(1_000_000_000_000 + 60_001);
    expect(l.check('k').allowed).toBe(true);
  });

  it('uses a strictly greater-than cutoff like the remote-scan limiter', () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_000_000_000_000);
    const l = createSlidingWindowLimiter({ limit: 1, windowMs: 60_000 });
    expect(l.check('k').allowed).toBe(true);
    vi.setSystemTime(1_000_000_000_000 + 59_999);
    expect(l.check('k').allowed).toBe(false);
    vi.setSystemTime(1_000_000_000_000 + 60_000);
    expect(l.check('k').allowed).toBe(true);
  });
});
