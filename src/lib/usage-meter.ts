import { getLocalUserPlan } from "@/lib/plan-gate";
import {
  getThrottlingStatus,
  getCapabilities,
  type PlanId,
} from "@/utils/planFeatures";
import {
  getUsage,
  incrementScanCount,
  incrementApiCall,
  getDailyScanCount,
  reserveApiCall,
  commitApiCall,
  releaseApiCall,
} from "@/lib/db/stores/usage-store";
import { currentMonth } from "@/lib/db";
import { scanQuotaPeriod } from "@/lib/scan-quota";

export type { UsageRecord } from "@/lib/db/stores/usage-store";

export { getUsage, incrementScanCount, incrementApiCall, getDailyScanCount };

/**
 * A unit of monthly quota held for the duration of one request.
 *
 * `release()` is idempotent and safe to call on a path that never threw; the
 * wrapper in `@/lib/http/quota` is the only thing expected to call it.
 */
export interface ApiQuotaReservation {
  allowed: boolean;
  used: number;
  limit: number;
  reservationId?: string;
  /** Settle a successful request whose store deferred the write. */
  commit(): Promise<void>;
  release(): Promise<void>;
}

/**
 * Reserve one unit of monthly API quota.
 *
 * Replaces the `checkApiQuota()` + `incrementApiCall()` pair, which let a burst
 * of concurrent requests all read the same stale `used` and all be admitted.
 */
export async function reserveApiQuota(
  userId: string,
  planOverride?: PlanId | null,
): Promise<ApiQuotaReservation> {
  // The license gate (intelligence-auth) resolves the plan via
  // getEffectivePlan (Supabase → local). Quota must agree, otherwise a plan
  // stored only in Supabase passes the gate but sees limit 0 → permanent 429.
  const plan = planOverride ?? (await getLocalUserPlan(userId));
  const caps = getCapabilities(plan);
  const limit = caps.API_REQUESTS_PER_MONTH;

  const result = await reserveApiCall(userId, limit);

  let settled = false;
  const settle = (fn: () => Promise<void>) => async () => {
    if (settled) return;
    settled = true;
    try {
      await fn();
    } catch (err) {
      // A failed settlement must not mask the response the caller is about to
      // send, but it is not something to swallow silently either.
      console.error(
        "[quota] failed to settle reserved API call",
        err instanceof Error ? err.message : err,
      );
    }
  };

  return {
    ...result,
    reservationId: result.reservationId,
    commit: settle(() => commitApiCall(userId, result.counted, result.reservationId)),
    release: settle(() => releaseApiCall(userId, result.counted, result.reservationId)),
  };
}

export async function checkApiQuota(
  userId: string,
  planOverride?: PlanId | null,
): Promise<{ allowed: boolean; used: number; limit: number }> {
  const month = currentMonth();
  const usage = await getUsage(userId, month);
  // The license gate (intelligence-auth) resolves the plan via
  // getEffectivePlan (Supabase → local). Quota must agree, otherwise a plan
  // stored only in Supabase passes the gate but sees limit 0 → permanent 429.
  const plan = planOverride ?? (await getLocalUserPlan(userId));
  const caps = getCapabilities(plan);
  const limit = caps.API_REQUESTS_PER_MONTH;
  if (limit === 0) return { allowed: false, used: usage.apiCalls, limit: 0 };
  return { allowed: usage.apiCalls < limit, used: usage.apiCalls, limit };
}

export async function checkScanQuota(
  userId: string,
): Promise<{ allowed: boolean; used: number; limit: number }> {
  const month = scanQuotaPeriod();
  const usage = await getUsage(userId, month);
  const plan = await getLocalUserPlan(userId);
  // Read-only preview for display/legacy callers. Admission must use
  // reserveScanQuota(), which checks and reserves atomically in Postgres.
  const limit = getCapabilities(plan).SCAN_RUNS_PER_MONTH;
  return { allowed: usage.scansCount < limit, used: usage.scansCount, limit };
}

export async function getThrottlingStatusForUser(userId: string): Promise<{
  mode: string;
  latencyMultiplier: number;
  warning: string | null;
}> {
  const dailyCount = await getDailyScanCount(userId);
  return getThrottlingStatus(dailyCount);
}
