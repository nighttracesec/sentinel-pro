/**
 * Sentinel: Intelligence lookup auth (Cloud Intelligence API)
 *
 * Resolves who is calling the read-only intelligence query — a signed-in web
 * session (subjectId) or a bearer API token (CLI, Oracle) — and enforces the
 * plan gate for token-mode callers. Pure decision logic with no Next.js
 * imports so it can be unit-tested directly.
 */

import { validateApiToken } from '@/lib/auth/api-tokens';
import { buildCapabilitiesEnvelope } from '@/lib/auth/capabilities';
import { getEffectivePlan } from '@/lib/plan-gate';

export interface IntelligenceCaller {
  subjectId: string;
  mode: 'session' | 'token' | 'group';
  /**
   * Least-privilege scopes carried by a bearer API token. Absent for session
   * callers and for legacy tokens minted before scoping existed.
   */
  scopes?: string[];
}

/** Exact 403 body for a caller whose plan lacks the lookup capability. */
export const LOOKUP_GATE_ERROR = 'Your plan does not include content intelligence lookup.';

/**
 * Exact 403 body for a caller with NO active subscription (never subscribed,
 * expired, or FREE). Distinct from the per-capability plan errors so consumers
 * (CLI, Oracle) can detect it and redirect the user to choose a plan.
 */
export const NO_ACTIVE_SUBSCRIPTION_ERROR = 'No active subscription. Choose a plan to continue.';
export const NO_ACTIVE_SUBSCRIPTION_CODE = 'NO_ACTIVE_SUBSCRIPTION';

/** Exact 403 body for a caller whose plan lacks the remote-scan capability. */
export const REMOTE_SCAN_GATE_ERROR = 'Your plan does not include remote scanning.';

/** Exact 403 body for a caller whose plan lacks the contribution capability. */
export const CONTRIBUTE_GATE_ERROR = 'Your plan does not include intelligence contribution.';

/** Exact 403 body when a token is valid but its scopes forbid the endpoint. */
export const TOKEN_SCOPE_GATE_ERROR = 'Your API token lacks the required scope for this operation.';

/**
 * Capability -> required token scope. A bearer token satisfies an endpoint when
 * it carries the specific scope OR the legacy/umbrella 'consumer' scope. This
 * makes newly-minted least-privilege tokens narrow while keeping existing
 * consumer tokens working unchanged.
 */
const TOKEN_SCOPE_BY_CAPABILITY = {
  content_intel_lookup: 'lookup',
  remote_scan: 'scan',
  contribute: 'contribute',
} as const;

function tokenAllowedScope(
  caller: Pick<IntelligenceCaller, 'mode' | 'scopes'> | undefined,
  capability: keyof typeof TOKEN_SCOPE_BY_CAPABILITY,
): boolean {
  if (!caller || caller.mode !== 'token') return true;
  const required = TOKEN_SCOPE_BY_CAPABILITY[capability];
  if (!required) return true;
  const scopes = caller.scopes ?? ['consumer'];
  return scopes.includes('consumer') || scopes.includes(required);
}

export type LookupCapabilityResult =
  | { ok: true }
  | { ok: false; status: number; error: string; code?: string };

/** Plan gate for token callers; scope gate for both modes when caller is given. */
async function assertPlanAndScope(
  subjectId: string,
  capability: keyof typeof TOKEN_SCOPE_BY_CAPABILITY,
  planError: string,
  caller?: Pick<IntelligenceCaller, 'mode' | 'scopes'>,
): Promise<LookupCapabilityResult> {
  if (!tokenAllowedScope(caller, capability)) {
    return { ok: false, status: 403, error: TOKEN_SCOPE_GATE_ERROR };
  }
  try {
    const plan = await getEffectivePlan(subjectId);
    if (!plan) {
      return { ok: false, status: 403, code: NO_ACTIVE_SUBSCRIPTION_CODE, error: NO_ACTIVE_SUBSCRIPTION_ERROR };
    }
    const envelope = buildCapabilitiesEnvelope({ subjectId, plan, tokenExpiresAt: Date.now() });
    if (envelope.capabilities[capability] !== true) {
      return { ok: false, status: 403, error: planError };
    }
    return { ok: true };
  } catch {
    return { ok: false, status: 403, error: planError };
  }
}

/**
 * Decide the caller identity. A signed-in session wins over a bearer token;
 * otherwise a valid (non-expired) API token authorizes token-mode access.
 * Returns null when neither credential is present or the token is invalid.
 *
 * THROWS when the token store itself is unavailable (e.g. the Supabase auth
 * backend is down). Callers must not treat that as an authentication failure —
 * use resolveIntelligenceCallerSafe, which maps it to 503.
 */
export async function resolveIntelligenceCaller({
  sessionUser,
  bearerToken,
}: {
  sessionUser: { id: string } | null;
  bearerToken: string | null;
}): Promise<IntelligenceCaller | null> {
  if (sessionUser && typeof sessionUser.id === 'string' && sessionUser.id.length > 0) {
    return { subjectId: sessionUser.id, mode: 'session' };
  }
  if (bearerToken && typeof bearerToken === 'string' && bearerToken.length > 0) {
    const validated = await validateApiToken(bearerToken);
    if (validated) {
      return { subjectId: validated.subjectId, mode: 'token', scopes: validated.scopes };
    }
  }
  return null;
}

/** 401 = the credential is bad. 503 = the auth authority could not be reached. */
export type CallerResolution =
  | { ok: true; caller: IntelligenceCaller }
  | { ok: false; status: 401 | 503; error: string };

export const INVALID_TOKEN_ERROR = 'Invalid or expired API token.';
export const AUTH_BACKEND_UNAVAILABLE_ERROR = 'Authentication backend unavailable.';

/**
 * Route-facing wrapper. A missing/invalid/expired/revoked credential is a 401
 * (never a 500); an unreachable auth backend is a 503. It never grants access.
 */
export async function resolveIntelligenceCallerSafe(input: {
  sessionUser: { id: string } | null;
  bearerToken: string | null;
}): Promise<CallerResolution> {
  try {
    const caller = await resolveIntelligenceCaller(input);
    if (!caller) return { ok: false, status: 401, error: INVALID_TOKEN_ERROR };
    return { ok: true, caller };
  } catch {
    return { ok: false, status: 503, error: AUTH_BACKEND_UNAVAILABLE_ERROR };
  }
}

/**
 * Fail-closed license gate for token-mode callers. A FREE/unknown plan, a
 * missing plan, or any resolution failure returns 403 — access is NEVER
 * granted when the plan cannot be resolved. When a caller is supplied, the
 * token's least-privilege scopes are also enforced.
 */
export async function assertLookupCapability(
  subjectId: string,
  caller?: Pick<IntelligenceCaller, 'mode' | 'scopes'>,
): Promise<LookupCapabilityResult> {
  return assertPlanAndScope(subjectId, 'content_intel_lookup', LOOKUP_GATE_ERROR, caller);
}

/**
 * Fail-closed license gate for remote manifest scans (token-mode callers).
 * A FREE/unknown plan, a missing plan, or any resolution failure returns 403 —
 * access is NEVER granted when the plan cannot be resolved. When a caller is
 * supplied, the token's least-privilege scopes are also enforced.
 */
export async function assertRemoteScanCapability(
  subjectId: string,
  caller?: Pick<IntelligenceCaller, 'mode' | 'scopes'>,
): Promise<LookupCapabilityResult> {
  return assertPlanAndScope(subjectId, 'remote_scan', REMOTE_SCAN_GATE_ERROR, caller);
}

/**
 * Fail-closed license gate for intelligence contributions (token-mode callers).
 * A FREE/unknown plan, a missing plan, or any resolution failure returns 403 —
 * access is NEVER granted when the plan cannot be resolved. When a caller is
 * supplied, the token's least-privilege scopes are also enforced.
 */
export async function assertContributeCapability(
  subjectId: string,
  caller?: Pick<IntelligenceCaller, 'mode' | 'scopes'>,
): Promise<LookupCapabilityResult> {
  return assertPlanAndScope(subjectId, 'contribute', CONTRIBUTE_GATE_ERROR, caller);
}
