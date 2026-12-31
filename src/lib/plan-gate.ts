import { NextResponse } from 'next/server';
import { getCapabilities, PLAN_ORDER } from '@/utils/planFeatures';
import { getPayPalSession } from '@/lib/session';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';
import { getProfileTier, getProfileEntitlement, getProfileField } from '@/lib/db/stores/profile-store';
import { countReposByOwner } from '@/lib/db/stores/repositories-store';
import type { PlanId, PlanCapabilities } from '@/utils/planFeatures';

/**
 * Auth identity is discriminated by provider.
 *
 * - SUPABASE: subjectId is the UUID (auth.users.id). Canonical identity.
 * - PAYPAL: subjectId is PayPal's external identifier. COMPATIBILITY MODE only —
 *   no new features, no migration targets, best-effort support.
 */
export type AuthUser =
  | { provider: 'SUPABASE'; subjectId: string; email?: string }
  | { provider: 'PAYPAL'; subjectId: string; email?: string };

export function isSupabaseUser(user: AuthUser): user is AuthUser & { provider: 'SUPABASE' } {
  return user.provider === 'SUPABASE';
}

export function isLegacyPaypalUser(user: AuthUser): user is AuthUser & { provider: 'PAYPAL' } {
  return user.provider === 'PAYPAL';
}

export function normalizeTier(tier: string): string {
  return tier.trim().toUpperCase().replace(/\s+/g, '_');
}

export async function getUserPlanFromSupabase(subjectId: string): Promise<PlanId | null> {
  try {
    const supabase = getSupabaseAdmin();
    const { data } = await supabase
      .from('profiles')
      .select('tier')
      .eq('id', subjectId)
      .maybeSingle();
    if (data?.tier) {
      const normalized = normalizeTier(data.tier);
      if (PLAN_ORDER.includes(normalized as PlanId)) return normalized as PlanId;
    }
  } catch {
    // fall through
  }
  return null;
}

export async function getAuthUser(): Promise<AuthUser | null> {
  // 1. Check Supabase Auth (web users logged in via GitHub on the SaaS).
  //    For SaaS users, subjectId is the UUID (auth.users.id).
  try {
    const supabase = await createSupabaseServer();
    const { data: { user } } = await supabase.auth.getUser();
    if (user) {
      return { subjectId: user.id, email: user.email || undefined, provider: 'SUPABASE' };
    }
  } catch {
    // Supabase not available (e.g. missing env vars in local/CLI context) — continue to fallbacks
  }

  // 2. Check PayPal OAuth session (legacy web auth — compatibility mode).
  //    subjectId here is PayPal's external identifier, NOT a UUID.
  const paypalSession = await getPayPalSession();
  if (paypalSession) {
    return { subjectId: paypalSession.userId, provider: 'PAYPAL' };
  }

  return null;
}

export async function getLocalUserPlan(subjectId: string): Promise<PlanId | null> {
  try {
    const tier = await getProfileTier(subjectId);
    if (tier) {
      const normalized = normalizeTier(tier) as PlanId;
      if (PLAN_ORDER.includes(normalized)) return normalized;
    }
  } catch (err) {
    console.error('[PLAN-GATE] Failed to get user plan:', err);
  }
  return null;
}

export async function checkPlanGate(
  subjectId: string | undefined,
  requiredMinPlan: PlanId | string,
  email?: string,
  overridePlan?: PlanId | string | null,
): Promise<{ allowed: boolean; plan: PlanId | null; reason?: string }> {
  // Admin bypass: check both email and subjectId (ADMIN_USER_ID)
  if (isAdmin(email ?? null, subjectId ?? null)) {
    return { allowed: true, plan: 'ENTERPRISE' as PlanId };
  }

  const rawUserPlan = overridePlan || (subjectId ? await getLocalUserPlan(subjectId) : null);
  const userPlan: PlanId | null = rawUserPlan ? normalizeTier(rawUserPlan) as PlanId : null;
  const reqMinPlan = normalizeTier(requiredMinPlan) as PlanId;

  if (!userPlan) {
    return { allowed: false, reason: 'No active subscription. Please subscribe to access this feature.', plan: null };
  }

  const userIdx = PLAN_ORDER.indexOf(userPlan);
  const requiredIdx = PLAN_ORDER.indexOf(reqMinPlan);

  // Unknown plan ids (userIdx/requiredIdx = -1) must never grant access.
  // A legacy required plan id (e.g. 'PRO') is treated as "any paid plan".
  if (userIdx < 0) {
    return {
      allowed: false,
      plan: userPlan,
      reason: `Plan ${userPlan} no es un plan reconocido.`
    };
  }

  const effectiveRequiredIdx = requiredIdx < 0 ? 0 : requiredIdx;

  if (userIdx < effectiveRequiredIdx) {
    return {
      allowed: false,
      plan: userPlan,
      reason: `Plan ${userPlan} no cumple el mínimo requerido: ${reqMinPlan}.`
    };
  }

  return { allowed: true, plan: userPlan };
}

export type CapabilityName = keyof Pick<PlanCapabilities,
  'prScanning' | 'baselineScanning' | 'githubAppAutoScan' | 'apiAccess' | 'reportSigningCertified'>;

export async function checkCapability(
  subjectId: string | undefined,
  requiredCapability: CapabilityName,
  email?: string,
  overridePlan?: PlanId | string | null,
): Promise<{ allowed: boolean; plan: string | null; reason?: string }> {
  // Admin bypass: check both email and subjectId (ADMIN_USER_ID)
  if (isAdmin(email ?? null, subjectId ?? null)) {
    return { allowed: true, plan: 'ENTERPRISE' };
  }

  // Reads the raw tier (FREE / ENTERPRISE / legacy alias) so getCapabilities
  // can interpret it (FREE -> zero caps, legacy aliases -> ENTERPRISE caps).
  const rawUserPlan = overridePlan || (subjectId ? await getProfileTier(subjectId) : null);
  const normalized = rawUserPlan ? normalizeTier(rawUserPlan) : null;

  if (!normalized) {
    return { allowed: false, plan: null, reason: 'No active subscription. Please subscribe to access this feature.' };
  }

  const caps = getCapabilities(normalized);
  const allowed = caps[requiredCapability] === true;

  return allowed
    ? { allowed: true, plan: normalized }
    : { allowed: false, plan: normalized, reason: `This feature requires the ${requiredCapability} capability.` };
}

export async function checkReposLimit(subjectId: string): Promise<{ allowed: boolean; current: number; max: number }> {
  const plan = await getLocalUserPlan(subjectId);
  const caps = getCapabilities(plan);
  const max = caps.MAX_REPOS;

  try {
    const current = await countReposByOwner(subjectId);
    return { allowed: current < max, current, max };
  } catch {
    return { allowed: false, current: 0, max };
  }
}

export function requireMinPlan(requiredMinPlan: PlanId | string) {
  return async function guard(subjectId: string | undefined, email?: string): Promise<{ allowed: boolean; plan: PlanId | null; reason?: string } | NextResponse> {
    const check = await checkPlanGate(subjectId, requiredMinPlan, email);
    if (!check.allowed) {
      return NextResponse.json(
        { error: `Upgrade required: ${check.reason}` },
        { status: 403 }
      );
    }
    return check;
  };
}

export async function getEffectivePlan(subjectId: string): Promise<PlanId | null> {
  const entitlement = await getProfileEntitlement(subjectId);
  if (!entitlement) return null;
  const normalized = normalizeTier(entitlement.tier);
  if (!PLAN_ORDER.includes(normalized as PlanId)) return null;
  if (normalized !== 'FREE' && isEntitlementExpired(entitlement, await getProfileField<string>(subjectId, 'paypal_status'))) return null;
  return normalized as PlanId;
}

/**
 * Expiry rule for the intelligence gates (D1 + C3): a profile whose
 * `subscription_end` has passed is treated as expired ONLY when no PayPal
 * subscription is tracked. For PayPal-tracked profiles the live PayPal status
 * (verified by the reconciliation cron) is the authority, so a stale local
 * `subscription_end` must never cut off an ACTIVE subscriber. Admin grants
 * (`subscription_end = null`) are never expired.
 *
 * C3: a tracked subscription with a KNOWN-TERMINAL status (CANCELLED, INACTIVE,
 * EXPIRED, SUSPENDED) is revoked at request time — the CANCELLED webhook and
 * the reconciliation cron are both fallible (the cron marks `unchecked` and
 * skips on PayPal API failure), so their absence must not keep a lapsed,
 * cancelled subscriber on ENTERPRISE indefinitely. Only a status that still
 * represents payment intent (KEEP_STATUSES) protects the profile from a stale
 * local end. When no status has been recorded yet the PayPal subscription
 * remains the authority (unknown = not expired) — the cron's next successful
 * sweep resolves it.
 */
export function isEntitlementExpired(
  entitlement: {
    subscriptionEnd: string | null;
    paypalSubscriptionId: string | null;
    paypalStatus?: string | null;
  },
  paypalStatusFromStore?: string | null,
): boolean {
  if (entitlement.subscriptionEnd === null) return false;
  const status = (entitlement.paypalStatus ?? paypalStatusFromStore ?? '').toUpperCase();
  if (entitlement.paypalSubscriptionId) {
    if (status && KEEP_PAYPAL_STATUSES.has(status)) return false;
    if (status) {
      const parsedEnd = new Date(entitlement.subscriptionEnd).getTime();
      // Fail-closed: a corrupt timestamp on a revoked subscription must never
      // produce GRANTED.
      if (!Number.isFinite(parsedEnd)) return true;
      return parsedEnd <= Date.now();
    }
    return false;
  }
  const parsedEnd = new Date(entitlement.subscriptionEnd).getTime();
  // Fail-closed: an unparseable/corrupt timestamp (NaN) must never produce
  // GRANTED. Only an actually-valid future end keeps the entitlement.
  if (!Number.isFinite(parsedEnd)) return true;
  return parsedEnd <= Date.now();
}

const KEEP_PAYPAL_STATUSES = new Set(['APPROVAL_PENDING', 'APPROVED', 'ACTIVE']);
