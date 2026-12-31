import crypto from 'crypto';
import {
  isContentIntelEnabled,
  lookupContentIntel,
  recordContentIntel,
  isDecisiveState,
  normalizeIntegrity,
  type ContentIntelRecord,
  type ContentIntelState,
  type ContentIntelVerdict,
  type ContentIntelEvidence,
} from './content_intel';
import {
  VERDICT_RANK,
  addEvidenceObservation,
  contributorHash,
  decideCanonicalUpgrade,
  evidenceFingerprint,
  getEvidenceObservations,
  hasEvidenceObservation,
} from './content_intel_evidence';
import { reputationManifestHash } from './reputation_cache';
import {
  SIGNAL_TYPES_SET,
  MAX_SIGNALS,
  MAX_ECOSYSTEM_LENGTH,
  MAX_PACKAGE_LENGTH,
  MAX_VERSION_LENGTH,
  MAX_PACKAGE_HASH_LENGTH,
  ECOSYSTEM_PATTERN,
  hasControlChars,
  derivePackageIdentity,
  type ContributionIdentity,
} from './signals';

export const MAX_CONTRIBUTION_MANIFEST_BYTES = 262144;
export const MAX_ALERTS = 100;
export const MAX_DELTAS = 100;
export const MAX_SCANNER_VERSION_LENGTH = 64;

const CONTRIBUTION_STATES: ContentIntelVerdict[] = ['KNOWN_SAFE', 'SUSPICIOUS', 'MALICIOUS'];
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'WARNING', 'INFO'] as const;
const RISK_BANDS = ['low', 'medium', 'high', 'critical'] as const;

export interface Contribution {
  contentId: string;
  manifest: string;
  state: ContentIntelVerdict;
  scannerVersion: string;
  evidence: ContentIntelEvidence;
  /** Normalized signals (closed taxonomy, deduped, sorted). Optional. */
  signals?: string[];
  /** Package identity (ecosystem/package@version). Optional. */
  identity?: ContributionIdentity;
}

export type ContributionValidationResult =
  | { ok: true; contribution: Contribution }
  | { ok: false; error: string };

export function deriveContentIdFromManifest(manifest: string): string | null {
  if (typeof manifest !== 'string' || manifest.length === 0) return null;
  return 'sha512:' + crypto.createHash('sha512').update(manifest, 'utf8').digest('hex');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidAlert(value: unknown): boolean {
  if (!isRecord(value)) return false;
  if (typeof value.type !== 'string') return false;
  if (typeof value.severity !== 'string' || !(SEVERITIES as readonly string[]).includes(value.severity)) return false;
  if (typeof value.riskLevel !== 'number' || !Number.isFinite(value.riskLevel) || value.riskLevel < 0 || value.riskLevel > 10) return false;
  if (typeof value.message !== 'string') return false;
  if (value.evidence !== undefined && typeof value.evidence !== 'string') return false;
  if (value.script !== undefined && typeof value.script !== 'string') return false;
  if (value.category !== undefined && typeof value.category !== 'string') return false;
  return true;
}

/**
 * N3.2 signals: present → every item must be in the closed taxonomy, deduped,
 * ≤ MAX_SIGNALS. Absent/undefined → valid (backward compatible). Returns the
 * canonical sorted array, `undefined` when absent, or `null` on failure.
 * Exported for the N3.3 match endpoint, which validates signals identically.
 */
export function validateSignals(raw: unknown): string[] | undefined | null {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw) || raw.length > MAX_SIGNALS) return null;
  const seen = new Set<string>();
  const deduped: string[] = [];
  for (const s of raw) {
    if (typeof s !== 'string') return null;
    if (hasControlChars(s) || !SIGNAL_TYPES_SET.has(s)) return null;
    if (!seen.has(s)) {
      seen.add(s);
      deduped.push(s);
    }
  }
  return deduped.sort();
}

/**
 * N3.2 identity: present → `{ecosystem, package, version?, packageHash?}` with
 * ecosystem (≤32, trimmed, lowercased [a-z0-9._-]) and package (≤128, trimmed)
 * required. Absent/undefined → valid (backward compatible). Returns the
 * normalized identity, `undefined` when absent, or `null` on failure.
 * Exported for the N3.3 match endpoint, which validates identity identically.
 */
export function validateIdentity(raw: unknown): ContributionIdentity | undefined | null {
  if (raw === undefined) return undefined;
  if (!isRecord(raw)) return null;
  const ecosystemRaw = raw.ecosystem;
  const packageRaw = raw.package;
  if (typeof ecosystemRaw !== 'string' || typeof packageRaw !== 'string') return null;
  const ecosystem = ecosystemRaw.trim().toLowerCase();
  const pkg = packageRaw.trim();
  if (hasControlChars(ecosystem) || hasControlChars(pkg)) return null;
  if (ecosystem.length < 1 || ecosystem.length > MAX_ECOSYSTEM_LENGTH || !ECOSYSTEM_PATTERN.test(ecosystem)) return null;
  if (pkg.length < 1 || pkg.length > MAX_PACKAGE_LENGTH) return null;

  const identity: ContributionIdentity = { ecosystem, package: pkg };
  if (raw.version !== undefined) {
    if (typeof raw.version !== 'string') return null;
    const version = raw.version.trim();
    if (hasControlChars(version)) return null;
    if (version.length < 1 || version.length > MAX_VERSION_LENGTH) return null;
    identity.version = version;
  }
  if (raw.packageHash !== undefined) {
    if (typeof raw.packageHash !== 'string') return null;
    const packageHash = raw.packageHash.trim();
    if (hasControlChars(packageHash)) return null;
    if (packageHash.length < 1 || packageHash.length > MAX_PACKAGE_HASH_LENGTH) return null;
    identity.packageHash = packageHash;
  }
  return identity;
}

export function validateContribution(body: unknown): ContributionValidationResult {
  if (!isRecord(body)) return { ok: false, error: 'Invalid request body.' };

  const manifest = body.manifest;
  if (typeof manifest !== 'string' || manifest.trim().length === 0) {
    return { ok: false, error: 'Manifest is required.' };
  }
  if (Buffer.byteLength(manifest, 'utf8') > MAX_CONTRIBUTION_MANIFEST_BYTES) {
    return { ok: false, error: 'Manifest too large.' };
  }

  const contentId = normalizeIntegrity(typeof body.contentId === 'string' ? body.contentId : '');
  if (!contentId) return { ok: false, error: 'Malformed contentId.' };

  const state = body.state;
  if (typeof state !== 'string' || !(CONTRIBUTION_STATES as string[]).includes(state)) {
    return { ok: false, error: 'Invalid state.' };
  }

  const scannerVersion = body.scannerVersion;
  if (
    typeof scannerVersion !== 'string' ||
    scannerVersion.length < 1 ||
    scannerVersion.length > MAX_SCANNER_VERSION_LENGTH ||
    hasControlChars(scannerVersion)
  ) {
    return { ok: false, error: 'Invalid scannerVersion.' };
  }

  const evidence = body.evidence;
  if (!isRecord(evidence)) return { ok: false, error: 'Invalid evidence.' };
  if (typeof evidence.risk !== 'string' || !(RISK_BANDS as readonly string[]).includes(evidence.risk)) {
    return { ok: false, error: 'Invalid evidence.' };
  }
  if (typeof evidence.manifestHash !== 'string' || !/^[0-9a-f]{24}$/.test(evidence.manifestHash)) {
    return { ok: false, error: 'Invalid evidence.' };
  }
  if (!Array.isArray(evidence.alerts)) return { ok: false, error: 'Invalid evidence.' };
  if (evidence.alerts.length > MAX_ALERTS) return { ok: false, error: 'Too many alerts.' };
  for (const alert of evidence.alerts) {
    if (!isValidAlert(alert)) return { ok: false, error: 'Invalid evidence.' };
  }
  if (!Array.isArray(evidence.deltas)) return { ok: false, error: 'Invalid evidence.' };
  if (evidence.deltas.length > MAX_DELTAS) return { ok: false, error: 'Too many deltas.' };
  for (const delta of evidence.deltas) {
    if (!isValidAlert(delta)) return { ok: false, error: 'Invalid evidence.' };
  }

  const derived = deriveContentIdFromManifest(manifest);
  if (!derived || derived !== contentId) return { ok: false, error: 'contentId does not match manifest.' };

  if (reputationManifestHash(evidence.alerts as never, evidence.deltas as never) !== evidence.manifestHash) {
    return { ok: false, error: 'manifestHash does not match evidence.' };
  }

  const signals = validateSignals(evidence.signals);
  if (signals === null) return { ok: false, error: 'Invalid evidence.' };

  const identity = validateIdentity(body.identity);
  if (identity === null) return { ok: false, error: 'Invalid identity.' };

  // Signals are pool metadata, not part of the stored evidence (the fingerprint
  // covers alerts+deltas only) — carry only the evidence fields forward.
  const evidenceOnly = {
    risk: evidence.risk,
    manifestHash: evidence.manifestHash,
    alerts: evidence.alerts,
    deltas: evidence.deltas,
  };

  return {
    ok: true,
    contribution: {
      contentId,
      manifest,
      state: state as ContentIntelVerdict,
      scannerVersion,
      evidence: evidenceOnly as unknown as ContentIntelEvidence,
      signals,
      identity: identity ?? undefined,
    },
  };
}

export type ContributionDecision =
  | {
      applied: true;
      state: ContentIntelState;
      previousState: ContentIntelState;
      trigger: 'first_analysis' | 'reanalysis';
    }
  | {
      applied: false;
      reason: 'downgrade-rejected' | 'revoked-content' | 'verified-record';
      state: ContentIntelState;
      previousState: ContentIntelState;
    };

export function decideContribution(
  existing: ContentIntelRecord | null,
  contribution: Contribution,
): ContributionDecision {
  const previousState = existing?.state ?? 'UNKNOWN';
  if (existing?.state === 'REVOKED') {
    return { applied: false, reason: 'revoked-content', state: 'REVOKED', previousState: 'REVOKED' };
  }
  if (existing?.verified === true) {
    return { applied: false, reason: 'verified-record', state: existing.state, previousState: existing.state };
  }
  if (
    existing &&
    isDecisiveState(existing.state) &&
    VERDICT_RANK[contribution.state] < VERDICT_RANK[existing.state as ContentIntelVerdict]
  ) {
    return { applied: false, reason: 'downgrade-rejected', state: existing.state, previousState: existing.state };
  }
  return {
    applied: true,
    state: contribution.state,
    previousState,
    trigger: existing ? 'reanalysis' : 'first_analysis',
  };
}

export type ApplyContributionResult = {
  applied: boolean;
  reason?:
    | 'downgrade-rejected'
    | 'revoked-content'
    | 'verified-record'
    | 'disabled'
    | 'duplicate'
    | 'pending-corroboration';
  state: ContentIntelState;
  previousState: ContentIntelState;
  record?: ContentIntelRecord;
  /** True when this contribution's observation survived in the evidence pool. */
  newObservation?: boolean;
  /** True when the canonical was upgraded via ≥ MIN_CORROBORATION contributors. */
  corroborated?: boolean;
};

/**
 * Accept a scanner observation into the collective-intelligence memory.
 *
 * Flow: decide (REVOKED / verified / downgrade rejections) → dedupe → (new
 * observation in the pool) → aggregation → persist canonical (only if its state
 * changed) + pool.
 *
 *   - An identical re-submission (same contentId + same evidence + same state)
 *     is a `duplicate` NO-OP: no usage, no canonical re-write, no pool write.
 *   - A verified:true or REVOKED record is never touched — not even to add
 *     evidence to the pool (poison-resistant invariant).
 *   - An unverified canonical is only ever upgraded by rank, and only after
 *     corroboration (≥ MIN_CORROBORATION distinct contributors, same decisive
 *     state, non-empty distinct evidence). A not-yet-corroborated upgrade is
 *     `pending-corroboration`: the observation survives, the canonical does not
 *     move. A canonical is never produced with verified:true here.
 *   - `subjectId` is hashed before it ever touches the pool (never persisted
 *     raw). Tests may omit it; it defaults to a shared anonymous hash.
 */
export function applyContribution(
  contribution: Contribution,
  opts?: { subjectId?: string },
): ApplyContributionResult {
  if (!isContentIntelEnabled()) {
    return { applied: false, reason: 'disabled', state: 'UNKNOWN', previousState: 'UNKNOWN' };
  }
  const existing = lookupContentIntel(contribution.contentId);
  const decision = decideContribution(existing, contribution);
  if (!decision.applied) {
    return { applied: false, reason: decision.reason, state: decision.state, previousState: decision.previousState };
  }

  const fingerprint = evidenceFingerprint(contribution.evidence);
  if (hasEvidenceObservation(contribution.contentId, fingerprint, contribution.state) && existing) {
    // Identical observation already in the pool and the canonical still exists:
    // a pure no-op. The canonical and pool are untouched.
    return {
      applied: false,
      reason: 'duplicate',
      state: existing.state,
      previousState: existing.state,
    };
  }

  addEvidenceObservation(contribution.contentId, {
    evidenceFingerprint: fingerprint,
    state: contribution.state,
    risk: contribution.evidence.risk,
    scannerVersion: contribution.scannerVersion,
    contributorHash: contributorHash(opts?.subjectId ?? 'anonymous'),
    firstSeenAt: Date.now(),
    count: 1,
    evidence: contribution.evidence,
    signals: contribution.signals,
    identity: contribution.identity ? derivePackageIdentity(contribution.identity) : undefined,
  });

  // No canonical record yet → the first observation seeds the canonical
  // (unverified). This is a creation, not an upgrade, so no corroboration.
  if (!existing) {
    const record = recordContentIntel({
      contentId: contribution.contentId,
      state: contribution.state,
      evidence: contribution.evidence,
      verified: false,
      trigger: 'first_analysis',
      scannerVersion: contribution.scannerVersion,
    });
    return {
      applied: true,
      state: contribution.state,
      previousState: 'UNKNOWN',
      record: record ?? undefined,
      newObservation: true,
    };
  }

  const existingRank = isDecisiveState(existing.state) ? VERDICT_RANK[existing.state as ContentIntelVerdict] : -1;
  const contributionRank = VERDICT_RANK[contribution.state];

  if (contributionRank > existingRank) {
    const agg = decideCanonicalUpgrade(existing, getEvidenceObservations(contribution.contentId));
    if (agg.upgrade) {
      const record = recordContentIntel({
        contentId: contribution.contentId,
        state: agg.state,
        evidence: agg.evidence,
        verified: false,
        trigger: 'corroborated',
        scannerVersion: contribution.scannerVersion,
      });
      return {
        applied: true,
        state: agg.state,
        previousState: existing.state,
        record: record ?? undefined,
        newObservation: true,
        corroborated: true,
      };
    }
    // Observation accepted; not enough independent corroboration yet.
    return {
      applied: false,
      reason: 'pending-corroboration',
      state: existing.state,
      previousState: existing.state,
      newObservation: true,
    };
  }

  // Equal rank (reaffirm) with NEW evidence: the observation is persisted, the
  // canonical state is unchanged.
  return {
    applied: true,
    state: contribution.state,
    previousState: existing.state,
    record: existing,
    newObservation: true,
  };
}
