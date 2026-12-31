/**
 * Sentinel: Content-Intel read-only query (Cloud Intelligence API)
 *
 * Lets an authenticated client (CLI, Oracle) ask the Cloud's collective
 * knowledge for a content identity WITHOUT mutating local state: a query never
 * touches the record, never seeds the reputation cache, and never counts as a
 * `cache_hit`. `usable` tells the caller whether the verdict can be trusted
 * without re-analysis, using the caller's scanner version and an optional max
 * age — a decisive record produced by a different scanner version or past the
 * TTL is returned but marked unusable so the caller re-analyzes locally.
 *
 * The record's own HMAC `signature` is included so a client sharing the key
 * (future L3 sync) can re-verify integrity end-to-end.
 */

import {
  CONTENT_INTEL_SCANNER_VERSION,
  DEFAULT_CONTENT_INTEL_TTL_MS,
  confidenceFromEvidence,
  isContentIntelEnabled,
  isDecisiveState,
  lookupContentIntel,
  needsRevalidation,
  normalizeIntegrity,
  type ContentIntelState,
  type ContentIntelVerdict,
  type RiskBand,
} from './content_intel';

export interface ContentIntelQueryOptions {
  /** Caller's scanner version; defaults to the server's current version. */
  scannerVersion?: string;
  /** Max record age the caller will trust; defaults to the standard TTL. */
  maxAgeMs?: number;
}

export type ContentIntelQueryMissReason = 'invalid' | 'revoked' | 'not_decisive' | 'scanner_mismatch' | 'ttl_expired';

export interface ContentIntelQueryResult {
  found: boolean;
  /** True when the caller may trust the verdict without re-analysis. */
  usable: boolean;
  reason?: ContentIntelQueryMissReason;
  contentId: string;
  state?: ContentIntelState;
  verdict?: ContentIntelVerdict;
  /** Latest recorded confidence (0..1) for this content. */
  confidence?: number;
  /** HMAC signature of the stored record (end-to-end integrity, key-shared clients). */
  signature?: string;
  /** Number of per-analysis evidence snapshots. */
  historyLength?: number;
  /** Scanner version that produced the stored verdict. */
  scannerVersion?: string;
  firstSeen?: number;
  lastSeen?: number;
  stateSince?: number;
  seenInRepoCount?: number;
  risk?: RiskBand;
  alertCount?: number;
  deltaCount?: number;
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  /** lifecycle-hook takeover signal from the latest analysis. */
  takeover?: boolean;
  /** True when the identity came from a well-formed registry SRI. */
  verified?: boolean;
}

/** Narrow a decisive state to a verdict, or undefined for UNKNOWN/SCANNING/REVOKED. */
function decisiveVerdict(state: ContentIntelState): ContentIntelVerdict | undefined {
  if (state === 'KNOWN_SAFE' || state === 'SUSPICIOUS' || state === 'MALICIOUS') return state;
  return undefined;
}

/**
 * Read-only lookup of the Cloud's collective verdict for a content identity.
 * Accepts a canonical `sha512:<hex>` id or a raw registry SRI.
 */
export function queryContentIntel(contentId: string, opts: ContentIntelQueryOptions = {}): ContentIntelQueryResult {
  const canonical = normalizeIntegrity(contentId);
  if (!canonical) return { found: false, usable: false, reason: 'invalid', contentId };
  if (!isContentIntelEnabled()) return { found: false, usable: false, contentId: canonical };

  const rec = lookupContentIntel(canonical);
  if (!rec) return { found: false, usable: false, contentId: canonical };

  const effectiveVersion = opts.scannerVersion ?? CONTENT_INTEL_SCANNER_VERSION;
  const effectiveMaxAge = opts.maxAgeMs ?? DEFAULT_CONTENT_INTEL_TTL_MS;
  const decisive = isDecisiveState(rec.state);
  const valid = rec.verified && !needsRevalidation(rec, effectiveVersion, effectiveMaxAge);

  let reason: ContentIntelQueryMissReason | undefined;
  if (!valid) {
    if (!decisive) reason = rec.state === 'REVOKED' ? 'revoked' : 'not_decisive';
    else if (rec.scannerVersion !== effectiveVersion) reason = 'scanner_mismatch';
    else reason = 'ttl_expired';
  }

  const verdict = decisiveVerdict(rec.state);
  const lastConfidence = rec.confidenceHistory?.[rec.confidenceHistory.length - 1];
  const latestSnapshot = rec.evidenceHistory?.[rec.evidenceHistory.length - 1];

  return {
    found: true,
    usable: valid,
    reason,
    contentId: canonical,
    state: rec.state,
    verdict,
    confidence:
      lastConfidence?.confidence ??
      (verdict ? confidenceFromEvidence(verdict, rec.evidence.alerts, rec.evidence.deltas) : undefined),
    signature: rec.signature,
    historyLength: rec.evidenceHistory?.length ?? 0,
    scannerVersion: rec.scannerVersion,
    firstSeen: rec.firstSeen,
    lastSeen: rec.lastSeen,
    stateSince: rec.stateSince,
    seenInRepoCount: rec.seenInRepoCount,
    risk: rec.evidence.risk,
    alertCount: rec.evidence.alerts.length,
    deltaCount: rec.evidence.deltas.length,
    critical: latestSnapshot?.critical ?? 0,
    high: latestSnapshot?.high ?? 0,
    medium: latestSnapshot?.medium ?? 0,
    low: latestSnapshot?.low ?? 0,
    takeover: latestSnapshot?.takeover ?? false,
    verified: rec.verified,
  };
}
