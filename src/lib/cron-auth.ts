import crypto from 'crypto';

/**
 * Constant-time comparison of an incoming Authorization header against the
 * expected `Bearer ${CRON_SECRET}` value. Both sides are SHA-256 hashed first
 * so timingSafeEqual always compares fixed-length digests (no length leak).
 *
 * Contract (identical for every cron endpoint):
 *   - missing header     -> false  (caller: 401)
 *   - wrong bearer token -> false  (caller: 401)
 *   - CRON_SECRET unset  -> caller must 500 before calling this
 */
export function timingSafeBearerCompare(actual: string | null, expected: string): boolean {
  if (!actual) return false;
  const a = crypto.createHash('sha256').update(actual).digest();
  const b = crypto.createHash('sha256').update(`Bearer ${expected}`).digest();
  return crypto.timingSafeEqual(a, b);
}
