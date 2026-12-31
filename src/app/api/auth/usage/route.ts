import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser, getEffectivePlan } from '@/lib/plan-gate';
import { resolveIntelligenceCallerSafe } from '@/lib/auth/intelligence-auth';
import { getUsage } from '@/lib/db/stores/usage-store';
import { getCapabilities } from '@/utils/planFeatures';
import { currentMonth } from '@/lib/db';
import { scanQuotaPeriod } from '@/lib/scan-quota';
import { readScanRunUsage } from '@/lib/db/stores/scan-quota-store';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * GET /api/auth/usage — monthly "pulso" (full-engine API) consumption for a
 * caller, pooled across every repository/scan they ran. The allowance is the
 * plan's API_REQUESTS_PER_MONTH, sold as "pulsos"; usage_logs is keyed by
 * subjectId + month, so the number is inherently shared across all repos.
 *
 * Works for both a Supabase session (dashboard) and a bearer consumer token
 * (CLI/Oracle). Same auth paths as /api/scan/remote.
 */
export interface UsageEnvelope {
  subjectId: string;
  plan: string | null;
  period: string;
  used: number;
  limit: number;
  remaining: number;
  ratio: number;
  scans: { period: string; used: number; limit: number; remaining: number; ratio: number };
}

export async function GET(request: NextRequest) {
  const sessionUser = await getAuthUser();
  const authorization = request.headers.get('authorization') ?? '';
  const bearerToken = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).trim()
    : null;

  const resolution = await resolveIntelligenceCallerSafe({
    sessionUser: sessionUser ? { id: sessionUser.subjectId } : null,
    bearerToken,
  });
  if (!resolution.ok) {
    return NextResponse.json({ error: resolution.error }, { status: resolution.status });
  }
  const caller = resolution.caller;

  const plan = await getEffectivePlan(caller.subjectId);
  const caps = getCapabilities(plan);
  const period = currentMonth();
  const usage = await getUsage(caller.subjectId, period);
  const scanPeriod = scanQuotaPeriod();
  let scansUsed: number;
  try {
    scansUsed = await readScanRunUsage(caller.subjectId, scanPeriod);
  } catch {
    return NextResponse.json({ error: 'Hosted scan usage is temporarily unavailable.' }, { status: 503 });
  }

  const limit = caps.API_REQUESTS_PER_MONTH === undefined ? 0 : caps.API_REQUESTS_PER_MONTH;
  const used = usage.apiCalls;
  const remaining = Math.max(0, limit - used);
  const ratio = limit > 0 ? Math.min(1, used / limit) : 1;
  const scansLimit = caps.SCAN_RUNS_PER_MONTH;
  const scans = {
    period: scanPeriod,
    used: scansUsed,
    limit: scansLimit,
    remaining: Math.max(0, scansLimit - scansUsed),
    ratio: scansLimit > 0 ? Math.min(1, scansUsed / scansLimit) : 1,
  };

  return NextResponse.json(
    { subjectId: caller.subjectId, plan, period, used, limit, remaining, ratio, scans },
    { status: 200 },
  );
}
