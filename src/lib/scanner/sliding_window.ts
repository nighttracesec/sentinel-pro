export interface SlidingWindowLimiter {
  check(key: string): { allowed: boolean; retryAfterSeconds: number };
  reset(): void;
}

export function createSlidingWindowLimiter(opts: { limit: number; windowMs: number }): SlidingWindowLimiter {
  const rateWindow = new Map<string, number[]>();
  return {
    check(key) {
      const now = Date.now();
      const cutoff = now - opts.windowMs;
      const timestamps = (rateWindow.get(key) ?? []).filter((t) => t > cutoff);
      if (timestamps.length >= opts.limit) {
        rateWindow.set(key, timestamps);
        return { allowed: false, retryAfterSeconds: Math.ceil(opts.windowMs / 1000) };
      }
      timestamps.push(now);
      rateWindow.set(key, timestamps);
      return { allowed: true, retryAfterSeconds: 0 };
    },
    reset() {
      rateWindow.clear();
    },
  };
}
