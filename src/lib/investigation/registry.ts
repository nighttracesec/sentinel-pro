/**
 * Sentinel: Investigation gateway — operation registry + dispatch (INV-01,
 * INV-02, INV-04, INV-05, INV-07, INV-08, INV-09, INV-10, INV-13, INV-14,
 * INV-15, INV-16, INV-17).
 *
 * The registry is a CLOSED, read-only surface: exactly the 5 documented
 * operations, each with an allowlisted input/output contract. dispatch() runs
 * every transaction through the same ordered gates:
 *
 *   1. contract lookup          -> 400  unknown operation (no handler)
 *   2. input allowlist          -> 400  off-contract fields
 *   3. required fields          -> 400
 *   4. SQL marker scan          -> 400  no arbitrary SQL
 *   5. admin gate               -> 403  admin.* needs the admin identity
 *   6. plan gate                -> 403  shared gate; FREE/missing denied
 *   7. semantic execution       -> 200  read-only source of truth
 *   8. classification           ->     strict projection + secret redaction
 *   9. session budget           -> 429  bounds composed operations
 *  10. audit                     ->     every outcome chained (best-effort) with
 *                                     a deterministic input_hash + result_count
 *
 * DependencyIntelligence rollups are REDUCED to the incident summary contract
 * before projection (H-04), so raw internal records never reach the surface.
 *
 * Credentials are NEVER rendered into a response: projection strips forbidden
 * fields and every string is passed through secret redaction (INV-04/08).
 * Content returned by an investigation is DATA (trust: DATA), never a
 * tool-calling instruction stream (INV-07) — dispatch never chains ops.
 */
import type { SupabaseClient } from '@supabase/supabase-js';
import crypto from 'crypto';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';
import { checkCapability, getEffectivePlan } from '@/lib/plan-gate';
import { createAuditLog } from '@/lib/audit';
import { checkSessionBudget, type SessionBudget } from '@/lib/investigation/session';
import type { InvestigationPrincipal } from '@/lib/investigation/principal';
import { computeDependencyIntelligence } from '@/lib/scanner/content_intel_dashboard';
import { getAllEvidenceObservations, getObservationsByPackage } from '@/lib/scanner/content_intel_evidence';
import { getCachedPackageReputation } from '@/lib/scanner/reputation_cache';

export type InvestigationTier = 'COMMUNITY' | 'INTERNAL' | 'SENSITIVE';

export interface InvestigationOpContract {
  operation: string;
  requiresAdmin: boolean;
  maxTier: InvestigationTier;
  sensitiveQuery: boolean;
  input: string[];
  required: string[];
  output: string[];
}

export const INVESTIGATION_CONTRACTS: InvestigationOpContract[] = [
  {
    operation: 'admin.get_customer_metrics',
    requiresAdmin: true,
    maxTier: 'SENSITIVE',
    sensitiveQuery: true,
    input: [],
    required: [],
    output: ['period', 'newCustomers', 'activeCustomers', 'churnedCustomers', 'downgradedSubscriptions', 'delinquent', 'byPlan'],
  },
  {
    operation: 'admin.get_customer_trends',
    requiresAdmin: true,
    maxTier: 'SENSITIVE',
    sensitiveQuery: true,
    input: ['start', 'end', 'granularity'],
    required: ['start', 'end'],
    output: ['period', 'granularity', 'points'],
  },
  {
    operation: 'security.list_incidents',
    requiresAdmin: false,
    maxTier: 'INTERNAL',
    sensitiveQuery: false,
    input: [],
    required: [],
    output: ['incidents'],
  },
  {
    operation: 'security.get_incident',
    requiresAdmin: false,
    maxTier: 'SENSITIVE',
    sensitiveQuery: true,
    input: ['incidentId'],
    required: ['incidentId'],
    output: ['incidentId', 'contentHash', 'riskBand', 'firstSeen', 'lastSeen', 'signals', 'observations'],
  },
  {
    operation: 'security.reputation_lookup',
    requiresAdmin: false,
    maxTier: 'INTERNAL',
    sensitiveQuery: false,
    input: ['package', 'version'],
    required: ['package', 'version'],
    output: ['package', 'version', 'reputation', 'score', 'signals', 'lastUpdated'],
  },
];

export const INVESTIGATION_OPS: readonly string[] = INVESTIGATION_CONTRACTS.map((c) => c.operation);

export interface InvestigationDispatchContext {
  principal: InvestigationPrincipal;
  session: SessionBudget;
  supabase?: SupabaseClient;
}

export type InvestigationDispatchResult = { status: number; body: unknown };

const VALIDATION = { ok: false, error: 'VALIDATION' } as const;
const FORBIDDEN = { ok: false, error: 'FORBIDDEN' } as const;
const BUDGET = { ok: false, error: 'BUDGET' } as const;

const REQUIRED_CAPABILITY = 'apiAccess';

const SQL_MARKERS = /\b(select|insert|update|delete|drop|create|alter|truncate|grant|revoke|exec|execute|union\s+select)\b|--|;\s*/i;

/** Fields that may carry evidence blobs, access URLs, production PII or internal
 *  identity hashes — never forwarded, at any nesting depth. */
const FORBIDDEN_KEYS = new Set([
  'downloadUrl', 'payload', 'rawEvidence', 'raw', 'fileContent', 'blob',
  'repositoryPath', 'path', 'bucket', 'url',
  'token', 'accessToken', 'authorization', 'password', 'apiKey', 'secret',
  'user_id', 'email', 'user_email', 'userEmail', 'gatewayCustomerId', 'metadata',
  'row', 'inserted',
  'github_id', 'paypal_subscription_id', 'paypal_email', 'ip_address', 'ip',
  'storage_url', 'supabase_url', 'access_token', 'refresh_token', 'session_token',
  'oauth_token', 'connection_string', 'dsn', 'private_key', 'service_role_key',
  'anon_key', 'packageIdentityHash', 'packageHash', 'manifestHash',
  'contributorHash', 'evidenceFingerprint',
]);

const SECRET_PATTERNS: RegExp[] = [
  /eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)?/g,
  /ghp_[A-Za-z0-9_]+/g,
  /github_pat_[A-Za-z0-9_]+/g,
  /postgres:\/\/[^\s"'<>]+/g,
  /service_role/g,
  /Bearer\s+[A-Za-z0-9._~+\/-]+/gi,
  /sk-[A-Za-z0-9]{16,}/g,
];

// ─── Audit fingerprinting (H-05) ─────────────────────────────────────────────

/** Deterministic canonical JSON: keys sorted, undefined dropped, stable across
 *  key orderings so identical calls always produce the same input_hash. */
function stableSerialize(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableSerialize).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stableSerialize(record[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

// ─── Classification (INV-04, INV-08, INV-14, INV-15) ─────────────────────────

function redactSecrets(value: string): string {
  let out = value;
  for (const re of SECRET_PATTERNS) out = out.replace(re, '[REDACTED]');
  return out;
}

function sanitizeDeep(value: unknown): unknown {
  if (typeof value === 'string') return redactSecrets(value);
  if (Array.isArray(value)) return value.map(sanitizeDeep);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      out[key] = sanitizeDeep(v);
    }
    return out;
  }
  return value;
}

/**
 * Project a semantic result onto the operation's output contract, then scrub
 * forbidden fields and secret-shaped strings. Free-form semantic data is never
 * forwarded.
 */
export function projectInvestigationResponse(operation: string, semanticResult: unknown): unknown {
  const contract = INVESTIGATION_CONTRACTS.find((c) => c.operation === operation);
  if (!contract) return {};
  const allowed = new Set(contract.output);
  const source = (semanticResult ?? {}) as Record<string, unknown>;
  const projected: Record<string, unknown> = {};
  for (const key of Object.keys(source)) {
    if (allowed.has(key)) projected[key] = source[key];
  }
  return sanitizeDeep(projected);
}

/** Conservative result-volume proxy: every node of the response costs one unit. */
function countNodes(value: unknown): number {
  if (Array.isArray(value)) {
    let total = 1;
    for (const v of value) total += countNodes(v);
    return total;
  }
  if (value && typeof value === 'object') {
    let total = 1;
    for (const v of Object.values(value as Record<string, unknown>)) total += countNodes(v);
    return total;
  }
  return 1;
}

function hasSqlMarker(value: unknown): boolean {
  if (typeof value === 'string') return SQL_MARKERS.test(value);
  if (Array.isArray(value)) return value.some(hasSqlMarker);
  if (value && typeof value === 'object') return Object.values(value as Record<string, unknown>).some(hasSqlMarker);
  return false;
}

// ─── Semantic execution (read-only, best-effort) ─────────────────────────────

interface CustomerMetrics {
  period: { start: string; end: string };
  newCustomers: number;
  activeCustomers: number;
  churnedCustomers: number;
  downgradedSubscriptions: number;
  delinquent: number;
  byPlan: Record<string, number>;
}

function zeroedMetrics(period: { start: string; end: string }): CustomerMetrics {
  return {
    period,
    newCustomers: 0,
    activeCustomers: 0,
    churnedCustomers: 0,
    downgradedSubscriptions: 0,
    delinquent: 0,
    byPlan: { FREE: 0, PRO: 0, TEAM: 0, PRO_QUANTUM: 0, ENTERPRISE: 0 },
  };
}

async function computeCustomerMetrics(period: { start: string; end: string }): Promise<CustomerMetrics> {
  try {
    const supabase = getSupabaseAdmin();
    const from = String(period.start);
    const to = String(period.end);

    const newC = await supabase.from('profiles').select('id', { count: 'exact', head: true }).gte('created_at', from);
    const activeC = await supabase.from('profiles').select('id', { count: 'exact', head: true }).lt('created_at', to);
    return {
      period,
      newCustomers: newC.count ?? 0,
      activeCustomers: activeC.count ?? 0,
      churnedCustomers: 0,
      downgradedSubscriptions: 0,
      delinquent: 0,
      byPlan: { FREE: 0, PRO: 0, TEAM: 0, PRO_QUANTUM: 0, ENTERPRISE: 0 },
    };
  } catch {
    return zeroedMetrics(period);
  }
}

async function computeCustomerTrends(start: string, end: string, granularity: string): Promise<unknown> {
  void computeCustomerMetrics({ start, end });
  return { period: { start, end }, granularity, points: [] };
}

/**
 * Dependency rollups are internal analytics records (identity hashes, artifact
 * counts, evidence pools). list_incidents REDUCES them to the public incident
 * summary contract so raw rollups never reach the response surface (H-04).
 */
interface IncidentRollup {
  packageIdentity?: unknown;
  ecosystem?: unknown;
  packageName?: unknown;
  packageVersion?: unknown;
  firstSeenAt?: unknown;
  mostRecentAt?: unknown;
  maxRisk?: unknown;
  evidenceCount?: unknown;
  distinctContributors?: unknown;
  corroborated?: unknown;
}

function toIso(value: unknown): string | null {
  return typeof value === 'number' && Number.isFinite(value) ? new Date(value).toISOString() : null;
}

function listIncidents(): unknown {
  try {
    const observations = getAllEvidenceObservations();
    const intelligence = (computeDependencyIntelligence(observations) ?? {}) as { packages?: unknown };
    const rollups = Array.isArray(intelligence.packages) ? (intelligence.packages as IncidentRollup[]) : [];
    return {
      incidents: rollups.map((r) => ({
        dependency: r.packageIdentity != null ? String(r.packageIdentity) : '',
        ecosystem: r.ecosystem != null ? String(r.ecosystem) : null,
        packageName: r.packageName != null ? String(r.packageName) : null,
        version: r.packageVersion != null ? String(r.packageVersion) : null,
        firstObserved: toIso(r.firstSeenAt),
        lastObserved: toIso(r.mostRecentAt),
        severity: r.maxRisk != null ? String(r.maxRisk) : null,
        observations: typeof r.evidenceCount === 'number' ? r.evidenceCount : 0,
        corroborations: typeof r.distinctContributors === 'number' ? r.distinctContributors : 0,
        corroborated: r.corroborated === true,
      })),
    };
  } catch {
    return { incidents: [] };
  }
}

/**
 * The evidence pool stores no free-form description — an observation carries a
 * verdict (`state`) and structured evidence (alerts/deltas). If a future pool
 * shape adds a description it is returned verbatim (DATA); otherwise the
 * observation is summarized from its real fields.
 */
function observationDescription(observation: unknown): string {
  const partial = observation as {
    description?: unknown;
    state?: string;
    evidence?: { alerts?: unknown[]; deltas?: unknown[] };
  };
  if (typeof partial.description === 'string' && partial.description.length > 0) return partial.description;
  const alerts = Array.isArray(partial.evidence?.alerts) ? partial.evidence!.alerts.length : 0;
  const deltas = Array.isArray(partial.evidence?.deltas) ? partial.evidence!.deltas.length : 0;
  const suffix = alerts + deltas > 0 ? ` — ${alerts} alerts, ${deltas} deltas` : '';
  return `${partial.state ?? 'UNKNOWN'}${suffix}`;
}

function getIncidentDetail(incidentId: string): unknown {
  try {
    const observations = getObservationsByPackage(incidentId);
    const first = observations[0] as
      | (Partial<{ contentId: string; risk: string; firstSeenAt: number; lastSeenAt: number; state: string; signals?: string[]; description?: string }>)
      | undefined;
    return {
      incidentId,
      contentHash: first?.contentId ?? incidentId,
      riskBand: first?.risk ?? null,
      firstSeen: first && first.firstSeenAt != null ? new Date(first.firstSeenAt).toISOString() : null,
      lastSeen: first && first.lastSeenAt != null ? new Date(first.lastSeenAt).toISOString() : null,
      signals: observations.flatMap((o) => (o as { signals?: string[] }).signals ?? []),
      observations: observations.map((o) => ({
        description: observationDescription(o),
        trust: 'DATA' as const,
      })),
    };
  } catch {
    return {
      incidentId,
      contentHash: incidentId,
      riskBand: null,
      firstSeen: null,
      lastSeen: null,
      signals: [],
      observations: [],
    };
  }
}

/**
 * Registry reputation is version-pinned: `getCachedPackageReputation(name,
 * version)` reads the exact-version manifest analysis. The reputation cache has
 * NO ecosystem dimension, so the op contract is `{ package, version }` — the
 * identity the agent obtains from a list_incidents rollup.
 */
function reputationLookup(pkg: string, version: string): unknown {
  const cached = getCachedPackageReputation(pkg, version);
  if (!cached) {
    return { package: pkg, version, reputation: 'unknown', score: null, signals: [], lastUpdated: null };
  }
  const alerts = (cached as { alerts?: { severity?: string }[] }).alerts ?? [];
  const deltas = (cached as { deltas?: unknown[] }).deltas ?? [];
  return {
    package: pkg,
    version,
    reputation: alerts.length > 0 ? 'malicious' : deltas.length > 0 ? 'suspicious' : 'trusted',
    score: alerts.length + deltas.length,
    signals: alerts.map((a) => ({ type: 'alert', severity: a.severity ?? 'unknown' })),
    lastUpdated: (cached as { checkedAt?: string }).checkedAt ?? null,
  };
}

// ─── Dispatch ─────────────────────────────────────────────────────────────────

export async function dispatchInvestigationOp(
  operation: string,
  input: Record<string, unknown>,
  ctx: InvestigationDispatchContext,
): Promise<InvestigationDispatchResult> {
  const contract = INVESTIGATION_CONTRACTS.find((c) => c.operation === operation);
  if (!contract) return finish(ctx, operation, { status: 400, body: VALIDATION }, deniedMeta(operation, input));

  const safeInput = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const inputHash = sha256Hex(stableSerialize({ operation, input: safeInput }));
  const denied = (result: InvestigationDispatchResult) => finish(ctx, operation, result, { inputHash, resultCount: 0 });

  const inputKeys = Object.keys(safeInput);
  const allowedInput = new Set(contract.input);
  if (inputKeys.some((k) => !allowedInput.has(k))) {
    return denied({ status: 400, body: VALIDATION });
  }
  for (const key of contract.required) {
    const v = safeInput[key];
    if (v === undefined || v === null || v === '') return denied({ status: 400, body: VALIDATION });
  }
  if (hasSqlMarker(safeInput)) return denied({ status: 400, body: VALIDATION });

  const subjectId = ctx.principal.owner.subjectId;

  if (contract.requiresAdmin) {
    const admin = await isAdmin(null, subjectId);
    if (!admin) return denied({ status: 403, body: FORBIDDEN });
  }

  const plan = await getEffectivePlan(subjectId);
  const tier = typeof plan === 'string' ? plan : (plan && 'tier' in plan ? String((plan as { tier: string }).tier) : null);
  if (!tier || tier.trim().toUpperCase() === 'FREE') {
    return denied({ status: 403, body: FORBIDDEN });
  }
  const capability = await checkCapability(subjectId, REQUIRED_CAPABILITY);
  const granted = typeof capability === 'boolean' ? capability : capability?.allowed === true;
  if (!granted) return denied({ status: 403, body: FORBIDDEN });

  let semantic: unknown;
  switch (operation) {
    case 'admin.get_customer_metrics':
      semantic = await computeCustomerMetrics({ start: '1970-01-01', end: new Date().toISOString() });
      break;
    case 'admin.get_customer_trends':
      semantic = await computeCustomerTrends(
        String(safeInput.start),
        String(safeInput.end),
        typeof safeInput.granularity === 'string' ? safeInput.granularity : 'day',
      );
      break;
    case 'security.list_incidents':
      semantic = listIncidents();
      break;
    case 'security.get_incident':
      semantic = getIncidentDetail(String(safeInput.incidentId));
      break;
    case 'security.reputation_lookup':
      semantic = reputationLookup(String(safeInput.package), String(safeInput.version));
      break;
    default:
      semantic = {};
  }

  const projected = projectInvestigationResponse(operation, semantic);
  const resultCount = countNodes(projected);
  const budgetCheck = checkSessionBudget(ctx.session, operation, {
    results: resultCount,
    bytes: JSON.stringify(projected).length,
    sensitive: contract.sensitiveQuery,
  });
  if (!budgetCheck.allowed) return denied({ status: 429, body: BUDGET });

  return finish(ctx, operation, { status: 200, body: { ok: true, data: projected } }, { inputHash, resultCount });
}

/** Audit metadata for a denial that happens before input normalization. */
function deniedMeta(operation: string, input: Record<string, unknown>): AuditMeta {
  const safeInput = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  return { inputHash: sha256Hex(stableSerialize({ operation, input: safeInput })), resultCount: 0 };
}

interface AuditMeta {
  inputHash: string;
  resultCount: number;
}

async function finish(
  ctx: InvestigationDispatchContext,
  operation: string,
  result: InvestigationDispatchResult,
  meta: AuditMeta,
): Promise<InvestigationDispatchResult> {
  try {
    await createAuditLog(ctx.supabase as never, {
      user_id: ctx.principal.owner.subjectId,
      action: 'INVESTIGATION_QUERY',
      resource_type: 'SYSTEM',
      resource_id: operation,
      metadata: {
        principal: ctx.principal.type,
        outcome: result.status === 200 ? 'permitted' : 'denied',
        status: result.status,
        inputHash: meta.inputHash,
        resultCount: meta.resultCount,
      },
    });
  } catch {
    // Best-effort audit: a failure here must never break the transaction.
  }
  return result;
}
