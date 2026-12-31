import { createSlidingWindowLimiter, type SlidingWindowLimiter } from '@/lib/scanner/sliding_window';

/**
 * Cross-instance rate limiting.
 *
 * `createSlidingWindowLimiter` counts in module memory. That is a fine
 * performance guard and a poor security control: on Vercel every serverless
 * instance has its own heap, so the limit is enforced per instance rather than
 * per subject and the real ceiling is `limit * <instances>`. This wraps it with
 * a shared counter in Postgres so the limit means what it says.
 *
 * The in-memory window is kept as the first gate. It is not redundant: it
 * rejects a burst without a database round trip, and it is what `reset()`
 * clears, which is what keeps unit tests hermetic.
 *
 * `store` is injectable so tests can exercise the decision logic without a
 * database. The default store talks to Supabase with the admin client.
 */
export interface RateLimitStore {
  consume(key: string, limit: number, windowMs: number): Promise<{ allowed: boolean; retryAfterMs: number }>;
}

/**
 * The outcome of a single check.
 *
 * `degraded` is set when the shared counter could not be consulted, so a caller
 * can tell "you are over the limit" (429) apart from "the control could not run"
 * (503). Both deny under the default `failMode: 'closed'`, but the distinction
 * drives retry semantics and incident signal.
 */
export interface RateLimitDecision {
  allowed: boolean;
  retryAfterSeconds: number;
  degraded?: boolean;
}

export interface DistributedRateLimiter {
  check(key: string): Promise<RateLimitDecision>;
  reset(): void;
}

export type RateLimitFailMode = 'open' | 'closed';

export interface DistributedRateLimiterOptions {
  /** Namespaces the key so two limiters cannot consume each other's window. */
  name: string;
  limit: number;
  windowMs: number;
  store?: RateLimitStore;
  /**
   * What to do when the shared counter is unavailable (database/RPC error).
   *
   * `closed` (default): deny, and mark the decision `degraded`. An outage of the
   * shared counter means the cross-instance ceiling cannot be proven, and an
   * unenforceable security control must not silently disappear. That is the
   * failure the production incident hit: with the `consume_rate_limit` RPC
   * missing, the limiter failed open and the cross-instance limit was off while
   * the per-instance window kept the endpoint looking healthy.
   *
   * `open`: allow, relying only on the per-instance window. Availability wins
   * over the shared ceiling. Choose this only with an explicit, documented
   * reason; the per-instance window cannot enforce a shared ceiling.
   */
  failMode?: RateLimitFailMode;
}

export function createDistributedRateLimiter(opts: DistributedRateLimiterOptions): DistributedRateLimiter {
  const local: SlidingWindowLimiter = createSlidingWindowLimiter({ limit: opts.limit, windowMs: opts.windowMs });
  const store = opts.store ?? createSupabaseRateLimitStore();

  return {
    async check(key: string) {
      // Fast local reject first. Also the reason a saturated subject costs no
      // database traffic at all.
      const localResult = local.check(key);
      if (!localResult.allowed) return localResult;

      const sharedKey = `${opts.name}:${key}`;
      try {
        const shared = await store.consume(sharedKey, opts.limit, opts.windowMs);
        if (!shared.allowed) {
          return {
            allowed: false,
            retryAfterSeconds: Math.max(1, Math.ceil(shared.retryAfterMs / 1000)),
          };
        }
        return { allowed: true, retryAfterSeconds: 0 };
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        if ((opts.failMode ?? 'closed') === 'open') {
          // Explicit availability-first mode. Logged on every occurrence.
          console.warn(
            `[rate-limit] shared counter unavailable for ${sharedKey}; failMode=open, falling back to the per-instance window only`,
            reason,
          );
          return { allowed: true, retryAfterSeconds: 0, degraded: true };
        }
        // Fail closed. The shared ceiling is a security control; if it cannot be
        // consulted we deny and surface the control as unavailable rather than
        // pretending the request is within a limit that was never checked.
        console.warn(
          `[rate-limit] shared counter unavailable for ${sharedKey}; failMode=closed, denying request`,
          reason,
        );
        return {
          allowed: false,
          retryAfterSeconds: Math.max(1, Math.ceil(opts.windowMs / 1000)),
          degraded: true,
        };
      }
    },
    reset() {
      local.reset();
    },
  };
}

/**
 * Supabase-backed shared counter.
 *
 * Loaded lazily so that importing this module never pulls the database client
 * into a context that does not need it.
 */
function createSupabaseRateLimitStore(): RateLimitStore {
  return {
    async consume(key: string, limit: number, windowMs: number) {
      const { getAdmin } = await import('@/lib/db');
      const { data, error } = await getAdmin().rpc('consume_rate_limit', {
        p_key: key,
        p_limit: limit,
        p_window_ms: windowMs,
      });
      if (error) throw new Error(`consume_rate_limit failed: ${error.message}`);
      const row = (Array.isArray(data) ? data[0] : data) as { allowed?: boolean; retry_after_ms?: number } | null;
      if (!row || typeof row.allowed !== 'boolean') {
        throw new Error('consume_rate_limit returned an unexpected shape');
      }
      return { allowed: row.allowed, retryAfterMs: row.retry_after_ms ?? 0 };
    },
  };
}