/**
 * Sentinel: Content-Intel Match (N3.3 Intelligence Match & Evidence Presentation)
 *
 * Read-only resolution of the Cloud's shared knowledge for a scan: combines the
 * canonical verdict for a content identity (`queryContentIntel`) with the
 * evidence pool for that content AND for the reported package identity
 * (`getEvidenceObservations` / `getObservationsByPackage`), producing the
 * N3.3 `NO_MATCH / OBSERVED / CORROBORATED / MALICIOUS` ladder plus
 * `knownSignals` / `newBehaviorSignals` and de-identified `sharedEvidence`.
 *
 * Contract: docs/design/n33-intelligence-match.md (ratified). The pure core
 * (`resolveMatchCore`) is dataset-testable with synthetic observations; the
 * `computeMatch` facade reads the pool. This module NEVER mutates anything.
 *
 * Corroboration replicates `decideCanonicalUpgrade`'s threshold: per decisive
 * state, ≥ MIN_CORROBORATION DISTINCT contributor hashes each carrying
 * non-empty evidence (alerts+deltas > 0). Legacy migration contributors
 * (`legacy-migration:` synthetic hashes) are excluded — a lone real reporter
 * must not be confirmed by a backfilled synthetic row.
 */

import {
  MIN_CORROBORATION,
  LEGACY_CONTRIBUTOR_PREFIX,
  contributorHash,
  getEvidenceObservations,
  getObservationsByPackage,
  type EvidenceObservation,
} from './content_intel_evidence';
import { queryContentIntel, type ContentIntelQueryResult, type ContentIntelQueryMissReason } from './content_intel_query';
import { isDecisiveState, normalizeIntegrity, type ContentIntelVerdict, type RiskBand } from './content_intel';
import { canonicalSignals, derivePackageIdentity, type ContributionIdentity } from './signals';

export type MatchState = 'NO_MATCH' | 'OBSERVED' | 'CORROBORATED' | 'MALICIOUS';

export interface MatchRequest {
  /** Canonical `sha512:<hex>` content identity (or raw SRI — normalized here). */
  contentId: string;
  /** Validated package identity (ecosystem/package@version). Optional. */
  identity?: ContributionIdentity;
  /** Current-scan signals (closed taxonomy, canonicalized server-side). Optional. */
  signals?: string[];
  /** Caller's scanner version, for `needsRevalidation`. Optional. */
  scannerVersion?: string;
  /** Max record age the caller trusts. Optional (>0 finite only). */
  maxAgeMs?: number;
}

export interface MatchContentIdLevel {
  found: boolean;
  verified: boolean;
  usable: boolean;
  verdict: ContentIntelVerdict | null;
  confidence: number | null;
  signature: string | null;
  reason: ContentIntelQueryMissReason | null;
  historyLength: number | null;
}

export interface MatchIdentityLevel {
  packageIdentity: string;
  identityKnown: boolean;
  observations: number;
  distinctContributors: number;
  artifacts: number;
  corroborated: boolean;
  corroboratedState: ContentIntelVerdict | null;
  knownSignals: string[];
  maxRisk: RiskBand | null;
  firstSeen: number | null;
  hasCurrentArtifact: boolean;
}

export interface MatchSharedEvidence {
  observations: number;
  distinctContributors: number;
  artifacts: number;
  riskBand: RiskBand | null;
  corroborated: boolean;
  decisiveState: ContentIntelVerdict | null;
  firstSeen: number | null;
}

export interface MatchResult {
  state: MatchState;
  decisiveState: ContentIntelVerdict | null;
  contentId: string;
  revoked: boolean;
  contentIdLevel: MatchContentIdLevel;
  identityLevel: MatchIdentityLevel | null;
  match: {
    knownSignals: string[];
    newBehaviorSignals: string[];
    sharedEvidence: MatchSharedEvidence | null;
  };
}

const RISK_RANK: Record<RiskBand, number> = { low: 0, medium: 1, high: 2, critical: 3 };

function hasNonEmptyEvidence(o: EvidenceObservation): boolean {
  return o.evidence.alerts.length + o.evidence.deltas.length > 0;
}

/**
 * Synthetic contributor created by the N3.1 pool migration from a legacy
 * single-record layout: `contributorHash('legacy-migration:' + contentId)`.
 * Deterministic per contentId, so it can be recognized read-only.
 */
export function isSyntheticLegacyContributor(o: EvidenceObservation): boolean {
  return o.contributorHash === contributorHash(LEGACY_CONTRIBUTOR_PREFIX + o.contentId);
}

/**
 * Highest decisive state corroborated by ≥ MIN_CORROBORATION distinct real
 * contributors with non-empty evidence — the same threshold `decideCanonicalUpgrade`
 * uses, excluding synthetic migration rows. Returns null when nothing corroborates.
 */
export function corroboratedDecisiveState(observations: EvidenceObservation[]): ContentIntelVerdict | null {
  let best: ContentIntelVerdict | null = null;
  for (const state of ['KNOWN_SAFE', 'SUSPICIOUS', 'MALICIOUS'] as const) {
    const same = observations.filter(
      (o) => o.state === state && hasNonEmptyEvidence(o) && !isSyntheticLegacyContributor(o),
    );
    const contributors = new Set(same.map((o) => o.contributorHash));
    if (contributors.size >= MIN_CORROBORATION) best = state;
  }
  return best;
}

/** Union of observation groups, deduped on the pool's (contentId, fingerprint, state) key. */
function dedupeObservations(...groups: EvidenceObservation[][]): EvidenceObservation[] {
  const seen = new Set<string>();
  const out: EvidenceObservation[] = [];
  for (const group of groups) {
    for (const o of group) {
      const key = `${o.contentId}\u0000${o.evidenceFingerprint}\u0000${o.state}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(o);
    }
  }
  return out;
}

function maxRiskBand(obs: EvidenceObservation[]): RiskBand | null {
  if (obs.length === 0) return null;
  let best = obs[0].risk;
  for (const o of obs) if (RISK_RANK[o.risk] > RISK_RANK[best]) best = o.risk;
  return best;
}

function unionSignals(obs: EvidenceObservation[]): string[] {
  const set = new Set<string>();
  for (const o of obs) for (const s of o.signals ?? []) set.add(s);
  return [...set].sort();
}

function currentArtifactPresent(
  identityObservations: EvidenceObservation[],
  contentId: string,
  requestIdentity: ContributionIdentity | null,
): boolean {
  const present = identityObservations.some((o) => o.contentId === contentId);
  if (!requestIdentity?.packageHash) return present;
  const poolHashes = identityObservations.flatMap((o) => (o.identity?.packageHash ? [o.identity.packageHash] : []));
  if (poolHashes.length === 0) return present;
  return poolHashes.includes(requestIdentity.packageHash);
}

// ─── Pure core (dataset-testable, read-only) ────────────────────────────────

export interface MatchCoreInput {
  contentId: string;
  contentIdLevel: ContentIntelQueryResult;
  contentObservations: EvidenceObservation[];
  identityObservations: EvidenceObservation[];
  /** Validated, normalized identity from the request (or null). */
  requestIdentity: ContributionIdentity | null;
  /** Canonical (deduped, sorted) signals from the request. */
  requestSignals: string[];
}

/**
 * Pure N3.3 state resolution. Deterministic over its inputs — no DB access.
 */
export function resolveMatchCore(input: MatchCoreInput): MatchResult {
  const { contentId, contentIdLevel, contentObservations, identityObservations, requestIdentity, requestSignals } = input;
  const union = dedupeObservations(contentObservations, identityObservations);
  const corroborated = corroboratedDecisiveState(union);
  // queryContentIntel signals a REVOKED canonical via reason:'revoked' (no state
  // field is returned for revoked records), so both signals are honored.
  const revoked = contentIdLevel.state === 'REVOKED' || contentIdLevel.reason === 'revoked';
  const canonicalDecisive = contentIdLevel.found && contentIdLevel.state !== undefined && isDecisiveState(contentIdLevel.state);
  const canonicalKnown = contentIdLevel.found && contentIdLevel.state !== 'UNKNOWN' && contentIdLevel.state !== 'SCANNING';

  // §3 state ladder (order): MALICIOUS → CORROBORATED → OBSERVED → NO_MATCH.
  let state: MatchState;
  if (!revoked && contentIdLevel.state === 'MALICIOUS' && corroborated === 'MALICIOUS') {
    state = 'MALICIOUS';
  } else if (corroborated !== null) {
    state = 'CORROBORATED';
  } else if (
    (canonicalDecisive && contentIdLevel.verified === true) ||
    canonicalKnown ||
    contentObservations.length > 0 ||
    identityObservations.length > 0
  ) {
    state = 'OBSERVED';
  } else {
    state = 'NO_MATCH';
  }

  // decisiveState is an orthogonal axis: corroborated verdict for CORROBORATED
  // /MALICIOUS, else the canonical verdict, else null.
  const decisiveState: ContentIntelVerdict | null =
    state === 'MALICIOUS' || state === 'CORROBORATED' ? corroborated : (contentIdLevel.verdict ?? null);

  const identityLevel: MatchIdentityLevel | null = requestIdentity
    ? {
        packageIdentity: derivePackageIdentity(requestIdentity).packageIdentity,
        identityKnown: identityObservations.length > 0,
        observations: identityObservations.length,
        distinctContributors: new Set(identityObservations.map((o) => o.contributorHash)).size,
        artifacts: new Set(identityObservations.map((o) => o.contentId)).size,
        corroborated: corroboratedDecisiveState(identityObservations) !== null,
        corroboratedState: corroboratedDecisiveState(identityObservations),
        knownSignals: unionSignals(identityObservations),
        maxRisk: maxRiskBand(identityObservations),
        firstSeen:
          identityObservations.length > 0 ? Math.min(...identityObservations.map((o) => o.firstSeenAt)) : null,
        hasCurrentArtifact: currentArtifactPresent(identityObservations, contentId, requestIdentity),
      }
    : null;

  const knownSignals = unionSignals(union);
  const knownSet = new Set(knownSignals);
  const newBehaviorSignals = requestSignals.filter((s) => !knownSet.has(s));

  const sharedEvidence: MatchSharedEvidence | null =
    union.length === 0
      ? null
      : {
          observations: union.length,
          distinctContributors: new Set(union.map((o) => o.contributorHash)).size,
          artifacts: new Set(union.map((o) => o.contentId)).size,
          riskBand: maxRiskBand(union),
          corroborated: corroborated !== null,
          decisiveState: corroborated,
          firstSeen: Math.min(...union.map((o) => o.firstSeenAt)),
        };

  return {
    state,
    decisiveState,
    contentId: contentIdLevel.contentId || contentId,
    revoked,
    contentIdLevel: {
      found: contentIdLevel.found,
      verified: contentIdLevel.verified ?? false,
      usable: contentIdLevel.usable,
      verdict: contentIdLevel.verdict ?? null,
      confidence: contentIdLevel.confidence ?? null,
      signature: contentIdLevel.signature ?? null,
      reason: contentIdLevel.reason ?? null,
      historyLength: contentIdLevel.historyLength ?? null,
    },
    identityLevel,
    match: { knownSignals, newBehaviorSignals, sharedEvidence },
  };
}

// ─── Facade (reads canonical + pool) ────────────────────────────────────────

/**
 * Read-only match for a scan. The route validates identity/signals beforehand;
 * this facade normalizes the contentId and reads the canonical record and the
 * evidence pool (contentId-scoped + identity-scoped) before resolving.
 */
export function computeMatch(request: MatchRequest): MatchResult {
  const canonical = normalizeIntegrity(request.contentId) ?? request.contentId;
  const contentIdLevel = queryContentIntel(canonical, {
    scannerVersion: request.scannerVersion,
    maxAgeMs: request.maxAgeMs,
  });
  const contentObservations = getEvidenceObservations(canonical);
  let identityObservations: EvidenceObservation[] = [];
  if (request.identity) {
    identityObservations = getObservationsByPackage(derivePackageIdentity(request.identity).packageIdentityHash);
  }
  return resolveMatchCore({
    contentId: canonical,
    contentIdLevel,
    contentObservations,
    identityObservations,
    requestIdentity: request.identity ?? null,
    requestSignals: canonicalSignals(request.signals),
  });
}
