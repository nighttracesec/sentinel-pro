import { getCapabilities, PLAN_ORDER, PLAN_SUMMARIES } from '@/utils/planFeatures';

/**
 * Builds the exact 200 envelope returned by GET /api/auth/capabilities.
 * Pure and synchronous: takes a plan string, never touches the network or DB.
 */

export interface CapabilitiesEnvelopeInput {
  subjectId: string;
  plan: string | null | undefined;
  tokenExpiresAt: number;
  email?: string | null;
  /** Public origin (e.g. https://app.example.com) used to build the plan-landing URL. */
  landingUrl?: string | null;
}

export interface CapabilitiesEnvelope {
  user: string | null;
  subjectId: string;
  plan: string;
  planLabel: string;
  /** True only when the subject holds an active, paid entitlement (not FREE/expired). */
  planActive: boolean;
  /** Where a consumer must send the user to choose/upgrade a plan. null when unknown. */
  landingUrl: string | null;
  expiresAt: string;
  issuedAt: string;
  capabilities: {
    content_intel_lookup: boolean;
    remote_scan: boolean;
    contribute: boolean;
    oracle_integration: boolean;
    offline_sync: boolean;
    sbom: boolean;
    ai_review: boolean;
  };
  limits: {
    // Internal contract name (full-engine API consumption). The commercial
    // name for one unit of full-engine API consumption is a "pulso" (pulse).
    // pulsesPerMonth is the same allowance under its sold name.
    apiRequestsPerMonth: number;
    pulsesPerMonth: number;
    scanRunsPerMonth: number;
    maxRepos: number;
    retentionDays: number;
  };
}

function normalizePlan(plan: string | null | undefined): string {
  return (plan || '').toUpperCase().replace(/\s+/g, '_');
}

export function buildCapabilitiesEnvelope({
  subjectId,
  plan,
  tokenExpiresAt,
  email,
  landingUrl,
}: CapabilitiesEnvelopeInput): CapabilitiesEnvelope {
  const normalized = normalizePlan(plan);
  const caps = getCapabilities(normalized);

  // Consumer access is gated on the apiAccess flag. getCapabilities returns
  // ZERO_CAPABILITIES (apiAccess false) for FREE, unknown, and empty plans,
  // so a single flag check covers every "free/unknown" case.
  const hasApiAccess = caps.apiAccess === true;
  // remote_scan has one canonical source: the plan's own remote_scan behavioral
  // flag, floored by apiAccess. Deriving it purely from apiAccess made the flag
  // in planFeatures meaningless and let a plan declare remote scans while
  // denying API access (the PRO contradiction). A plan may now only remote-scan
  // if it declares the capability AND has API access.
  const remoteScan = caps.remote_scan === true && hasApiAccess;

  const effectivePlan = PLAN_ORDER.includes(normalized as never) ? normalized : 'FREE';
  const planLabel =
    PLAN_SUMMARIES.find((summary) => summary.id === effectivePlan)?.name ?? effectivePlan;

  return {
    user: email && email.length > 0 ? email : null,
    subjectId,
    plan: effectivePlan,
    planLabel,
    planActive: hasApiAccess,
    landingUrl: landingUrl ?? null,
    expiresAt: new Date(tokenExpiresAt).toISOString(),
    issuedAt: new Date().toISOString(),
    capabilities: {
      content_intel_lookup: hasApiAccess,
      remote_scan: remoteScan,
      contribute: hasApiAccess,
      oracle_integration: hasApiAccess,
      offline_sync: hasApiAccess,
      sbom: hasApiAccess,
      ai_review: hasApiAccess,
    },
    limits: {
      apiRequestsPerMonth: hasApiAccess ? caps.API_REQUESTS_PER_MONTH : 0,
      pulsesPerMonth: hasApiAccess ? caps.API_REQUESTS_PER_MONTH : 0,
      scanRunsPerMonth: caps.SCAN_RUNS_PER_MONTH,
      maxRepos: caps.MAX_REPOS,
      retentionDays: caps.RETENTION_DAYS,
    },
  };
}
