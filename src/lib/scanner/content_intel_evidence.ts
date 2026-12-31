/**
 * Sentinel: Content-Intel Evidence Pool + Aggregation Policy (N3.1 Intelligence
 * Evidence Layer)
 *
 * The Cloud's content-intelligence contribution feature is a collective
 * intelligence memory, not just a per-contentId verdict store. Every accepted
 * contribution is an OBSERVATION that survives in the evidence pool, while the
 * canonical record (content_intel) is a DERIVED view produced by the
 * aggregation policy.
 *
 * ── Evidence pool ────────────────────────────────────────────────────────────
 * Table `content_intel_evidence`, one row per unique observation:
 *   (content_id, evidence_fingerprint, state, risk, scanner_version,
 *    contributor_hash, first_seen_at, count, evidence_json)
 *
 *  Dedupe key = (content_id, evidence_fingerprint, state):
 *   - evidence_fingerprint = full sha256 over the CANONICAL, recursively
 *     key-SORTED JSON of `{"alerts":...,"deltas":...}` (N3.2). Two clients
 *     sending semantically identical evidence with different key orders hash
 *     EQUAL and dedupe as one observation. This is deliberately DISTINCT from
 *     `reputationManifestHash` (order-consistent per request, unchanged).
 *   - An identical re-submission (same contentId, same evidence, same state)
 *     matches an existing row and is a `duplicate` NO-OP: no usage increment,
 *     no canonical re-write, no `applied` telemetry.
 *   - A same-contentId observation with DIFFERENT evidence or a DIFFERENT
 *     state produces a NEW row (dedupe key differs) and aggregation runs.
 *
 * Only unverified-record contributions may add observations. Verified records
 * and REVOKED records are untouchable and never reach the pool.
 *
 * ── Aggregation policy (pure, deterministic) ─────────────────────────────────
 * `decideCanonicalUpgrade(existing, observations)` decides whether the
 * canonical UNVERIFIED record may be upgraded:
 *   - Corroboration threshold: ≥ MIN_CORROBORATION (2) DISTINCT contributors
 *     (hashed) reporting the SAME decisive state, each with non-empty distinct
 *     evidence (≥1 alert/delta; identical fingerprints dedupe, so a second
 *     contributor echoing the exact same evidence cannot corroborate).
 *   - Rank-only: the canonical only upgrades by rank
 *     KNOWN_SAFE(0) < SUSPICIOUS(1) < MALICIOUS(2); it NEVER downgrades.
 *   - The policy NEVER produces verified:true.
 *   - On upgrade the strongest corroborating evidence (max risk band, then max
 *     alert+delta count, then earliest first-seen) becomes canonical.evidence.
 *   - Content ids are evaluated independently: observations are keyed by
 *     content_id and never cross-contaminate.
 *
 * ── Migration ────────────────────────────────────────────────────────────────
 * `runEvidencePoolMigration` seeds one observation per EXISTING unverified
 * decisive content_intel record (previous single-record layout) using a
 * synthetic per-content contributor hash so legacy knowledge can corroborate
 * new observations. It is idempotent (marker row) and runs on the first pool
 * use after boot — mirroring the local-db schema-init pattern (lazy, guarded).
 */

import crypto from 'crypto';
import { getDb } from '@/lib/local-db';
import {
  isDecisiveState,
  type ContentIntelEvidence,
  type ContentIntelRecord,
  type ContentIntelState,
  type ContentIntelVerdict,
} from './content_intel';
import type { RiskBand } from './content_intel';
import { canonicalSignals, type ResolvedPackageIdentity } from './signals';

// ─── Policy constants (exported for tests) ───────────────────────────────────

/** Minimum DISTINCT (hashed) contributors needed to corroborate an upgrade. */
export const MIN_CORROBORATION = 2;

/** Canonical upgrade order — the canonical never moves down this ladder. */
export const VERDICT_RANK: Record<ContentIntelVerdict, number> = {
  KNOWN_SAFE: 0,
  SUSPICIOUS: 1,
  MALICIOUS: 2,
};

const RISK_RANK: Record<RiskBand, number> = { low: 0, medium: 1, high: 2, critical: 3 };

/** Synthetic contributor prefix used by the migration seed. */
export const LEGACY_CONTRIBUTOR_PREFIX = 'legacy-migration:';

const MAX_OBSERVATIONS_PER_CONTENT = 256;

// ─── Types ───────────────────────────────────────────────────────────────────

export interface EvidenceObservation {
  contentId: string;
  evidenceFingerprint: string;
  state: ContentIntelVerdict;
  risk: RiskBand;
  scannerVersion: string;
  /** sha256 of the contributor subjectId — the pool never stores raw ids. */
  contributorHash: string;
  firstSeenAt: number;
  /** Reserved: number of times this exact observation was seen (1 = first). */
  count: number;
  /** Full evidence carried so the strongest evidence can be persisted on upgrade. */
  evidence: ContentIntelEvidence;
  /** Canonical (deduped, sorted) normalized signals — cross-client correlation. */
  signals?: string[];
  /** Package identity (ecosystem/package@version) when the client supplied it. */
  identity?: ResolvedPackageIdentity | null;
}

export type CanonicalUpgradeDecision =
  | {
      upgrade: true;
      state: ContentIntelVerdict;
      /** Strongest corroborating evidence (persisted as canonical.evidence). */
      evidence: ContentIntelEvidence;
      distinctContributors: number;
    }
  | { upgrade: false; reason: 'no-corroboration' | 'verified-record' | 'revoked-record' | 'no-upgrade' };

// ─── Hashing helpers ─────────────────────────────────────────────────────────

/**
 * Canonical JSON serialization: deep, recursive, key-SORTED. Semantically
 * identical objects produce byte-identical strings regardless of key order, so
 * the evidence fingerprint below is order-independent across client
 * serializations. Arrays preserve element order (alerts/deltas order is
 * meaningful). `undefined` values are dropped to match JSON.stringify.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const parts: string[] = [];
  for (const key of keys) {
    const v = record[key];
    if (v === undefined) continue;
    parts.push(`${JSON.stringify(key)}:${canonicalJson(v)}`);
  }
  return `{${parts.join(',')}}`;
}

/**
 * N3.2 canonical evidence fingerprint: full sha256 over the recursively
 * key-SORTED canonical JSON of `{alerts, deltas}`. Order-independent — two
 * clients with the same evidence in different key orders hash EQUAL and dedupe
 * as one observation. (Distinct from `reputationManifestHash`, which stays
 * order-consistent per request.)
 */
export function canonicalEvidenceFingerprint(evidence: ContentIntelEvidence): string {
  return crypto
    .createHash('sha256')
    .update(canonicalJson({ alerts: evidence.alerts, deltas: evidence.deltas }))
    .digest('hex');
}

/**
 * Stable evidence fingerprint (dedupe evidence component): canonical,
 * order-independent hash over `{alerts, deltas}`. See
 * `canonicalEvidenceFingerprint`.
 */
export function evidenceFingerprint(evidence: ContentIntelEvidence): string {
  return canonicalEvidenceFingerprint(evidence);
}

/** sha256 hash of a contributor subjectId — never persisted raw. */
export function contributorHash(subjectId: string): string {
  return crypto.createHash('sha256').update(subjectId).digest('hex');
}

function hasSignals(evidence: ContentIntelEvidence): boolean {
  return evidence.alerts.length + evidence.deltas.length > 0;
}

function strongestEvidence(observations: EvidenceObservation[]): ContentIntelEvidence {
  let best = observations[0];
  for (const o of observations) {
    const cmp = RISK_RANK[o.risk] - RISK_RANK[best.risk];
    if (cmp > 0) {
      best = o;
    } else if (cmp === 0) {
      const aCount = o.evidence.alerts.length + o.evidence.deltas.length;
      const bCount = best.evidence.alerts.length + best.evidence.deltas.length;
      if (aCount > bCount) {
        best = o;
      } else if (aCount === bCount) {
        // N3.2 tiebreak: when evidence is otherwise tied, prefer the
        // observation carrying normalized signals, then one carrying a package
        // identity, then the earliest first-seen. Deterministic (documented).
        const aScore = ((o.signals?.length ?? 0) > 0 ? 2 : 0) + (o.identity ? 1 : 0);
        const bScore = ((best.signals?.length ?? 0) > 0 ? 2 : 0) + (best.identity ? 1 : 0);
        if (aScore > bScore) best = o;
        else if (aScore === bScore && o.firstSeenAt < best.firstSeenAt) best = o;
      }
    }
  }
  return best.evidence;
}

// ─── Aggregation policy (pure) ───────────────────────────────────────────────

/**
 * Decide whether the canonical UNVERIFIED record may be upgraded given the
 * evidence pool (already scoped to this content_id). Pure and deterministic.
 *
 * Guards (never violated): verified records and REVOKED records are never
 * upgraded; only rank-upgrades are considered (never downgrades); the result
 * is never `verified: true`.
 */
export function decideCanonicalUpgrade(
  existing: ContentIntelRecord | null,
  observations: EvidenceObservation[],
): CanonicalUpgradeDecision {
  if (existing?.verified === true) return { upgrade: false, reason: 'verified-record' };
  if (existing?.state === 'REVOKED') return { upgrade: false, reason: 'revoked-record' };

  const currentRank =
    existing && isDecisiveState(existing.state) ? VERDICT_RANK[existing.state as ContentIntelVerdict] : -1;
  if (currentRank >= VERDICT_RANK.MALICIOUS) return { upgrade: false, reason: 'no-upgrade' };

  const corroborated: Array<{ state: ContentIntelVerdict; observations: EvidenceObservation[]; contributors: number }> = [];
  for (const state of ['KNOWN_SAFE', 'SUSPICIOUS', 'MALICIOUS'] as const) {
    // Rank-only-upgrade guard: equal rank (reaffirm) and lower rank (downgrade)
    // never move the canonical via the aggregation policy.
    if (VERDICT_RANK[state] <= currentRank) continue;
    const same = observations.filter((o) => o.state === state && hasSignals(o.evidence));
    const contributors = new Set(same.map((o) => o.contributorHash));
    if (contributors.size >= MIN_CORROBORATION) {
      corroborated.push({ state, observations: same, contributors: contributors.size });
    }
  }
  if (corroborated.length === 0) return { upgrade: false, reason: 'no-corroboration' };

  // Highest corroborated rank wins (deterministic; distinct states never tie).
  corroborated.sort((a, b) => VERDICT_RANK[b.state] - VERDICT_RANK[a.state]);
  const chosen = corroborated[0];
  return {
    upgrade: true,
    state: chosen.state,
    evidence: strongestEvidence(chosen.observations),
    distinctContributors: chosen.contributors,
  };
}

// ─── Migration ───────────────────────────────────────────────────────────────

function legacyObservationFromRecord(rec: ContentIntelRecord): Omit<EvidenceObservation, 'contentId'> | null {
  if (rec.verified !== false) return null;
  if (!isDecisiveState(rec.state)) return null;
  const evidence = rec.evidence;
  if (!evidence || !Array.isArray(evidence.alerts) || !Array.isArray(evidence.deltas)) return null;
  return {
    evidenceFingerprint: evidenceFingerprint(evidence),
    state: rec.state as ContentIntelVerdict,
    risk: evidence.risk ?? 'low',
    scannerVersion: rec.scannerVersion ?? 'legacy',
    contributorHash: contributorHash(LEGACY_CONTRIBUTOR_PREFIX + rec.contentId),
    firstSeenAt: rec.firstSeen ?? Date.now(),
    count: 1,
    evidence,
  };
}

/** N3.2 pool columns (nullable, additive — legacy rows keep NULLs). */
const EVIDENCE_COLUMNS: ReadonlyArray<readonly [string, string]> = [
  ['signals_json', 'TEXT'],
  ['ecosystem', 'TEXT'],
  ['package_name', 'TEXT'],
  ['package_version', 'TEXT'],
  ['package_hash', 'TEXT'],
  ['package_identity', 'TEXT'],
  ['package_identity_hash', 'TEXT'],
];

/** ALTER a pre-existing pool table in place (self-healing, idempotent). */
function ensureEvidenceColumns(): void {
  let existing: Set<string> = new Set();
  try {
    existing = new Set(
      (getDb().prepare('PRAGMA table_info(content_intel_evidence)').all() as Array<{ name: string }>).map((c) => c.name),
    );
  } catch {
    return;
  }
  for (const [name, ddl] of EVIDENCE_COLUMNS) {
    if (existing.has(name)) continue;
    try {
      getDb().prepare(`ALTER TABLE content_intel_evidence ADD COLUMN ${name} ${ddl}`).run();
    } catch {
      // already added by a concurrent/prior run — continue
    }
  }
  try {
    getDb().exec(
      'CREATE INDEX IF NOT EXISTS idx_content_intel_evidence_pkg_identity_hash ON content_intel_evidence (package_identity_hash)',
    );
  } catch {
    // best-effort
  }
}

/**
 * N3.2 recompute: rewrite each stored evidence_fingerprint to the canonical,
 * order-independent hash derived deterministically from its evidence_json.
 * Idempotent — rows already canonical are skipped. When two previously-distinct
 * rows collide on the canonical fingerprint (semantically identical evidence
 * with different key orders), the older row is kept and the duplicate dropped
 * (that dedupe is exactly the point of the canonical fingerprint).
 */
function recomputeEvidenceFingerprints(): void {
  let rows: Array<{ content_id: string; evidence_fingerprint: string; state: string; evidence_json: string }> = [];
  try {
    rows = getDb()
      .prepare('SELECT content_id, evidence_fingerprint, state, evidence_json FROM content_intel_evidence')
      .all() as typeof rows;
  } catch {
    return;
  }
  const update = getDb().prepare(
    'UPDATE content_intel_evidence SET evidence_fingerprint = ? WHERE content_id = ? AND evidence_fingerprint = ? AND state = ?',
  );
  const remove = getDb().prepare(
    'DELETE FROM content_intel_evidence WHERE content_id = ? AND evidence_fingerprint = ? AND state = ?',
  );
  const exists = getDb().prepare(
    'SELECT 1 FROM content_intel_evidence WHERE content_id = ? AND evidence_fingerprint = ? AND state = ?',
  );
  for (const row of rows) {
    try {
      const canonical = canonicalEvidenceFingerprint(JSON.parse(row.evidence_json) as ContentIntelEvidence);
      if (canonical === row.evidence_fingerprint) continue;
      if (exists.get(row.content_id, canonical, row.state)) {
        // A semantically-identical row already exists → drop this duplicate.
        remove.run(row.content_id, row.evidence_fingerprint, row.state);
      } else {
        update.run(canonical, row.content_id, row.evidence_fingerprint, row.state);
      }
    } catch {
      // skip corrupt/legacy-shape row
    }
  }
}

/**
 * Seed the evidence pool from the previous single-record layout: one
 * observation per existing UNVERIFIED decisive record. Idempotent (marker rows
 * in `content_intel_evidence_migration`). Also applies the N3.2 schema upgrade
 * (new nullable columns + package-identity index) and the canonical fingerprint
 * recompute (separate marker table `content_intel_evidence_recompute`), so
 * re-runs never double-apply. Self-healing: creates all tables if the hosting
 * DB predates the schema init. Best-effort — never throws.
 */
export function runEvidencePoolMigration(): void {
  try {
    getDb().exec(`
      CREATE TABLE IF NOT EXISTS content_intel_evidence (
        content_id TEXT NOT NULL,
        evidence_fingerprint TEXT NOT NULL,
        state TEXT NOT NULL,
        risk TEXT NOT NULL,
        scanner_version TEXT NOT NULL,
        contributor_hash TEXT NOT NULL,
        first_seen_at INTEGER NOT NULL,
        count INTEGER NOT NULL DEFAULT 1,
        evidence_json TEXT NOT NULL,
        signals_json TEXT,
        ecosystem TEXT,
        package_name TEXT,
        package_version TEXT,
        package_hash TEXT,
        package_identity TEXT,
        package_identity_hash TEXT,
        PRIMARY KEY (content_id, evidence_fingerprint, state)
      );
      CREATE TABLE IF NOT EXISTS content_intel_evidence_migration (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        ran_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS content_intel_evidence_recompute (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        ran_at INTEGER NOT NULL
      );
    `);
    ensureEvidenceColumns();

    if (!getDb().prepare('SELECT ran_at FROM content_intel_evidence_migration WHERE id = 1').get()) {
      const rows = getDb()
        .prepare('SELECT content_id, record_json FROM content_intel')
        .all() as Array<{ content_id: string; record_json: string }>;
      const insert = getDb().prepare(
        `INSERT OR REPLACE INTO content_intel_evidence
           (content_id, evidence_fingerprint, state, risk, scanner_version, contributor_hash, first_seen_at, count, evidence_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const row of rows) {
        try {
          const rec = JSON.parse(row.record_json) as ContentIntelRecord;
          const obs = legacyObservationFromRecord(rec);
          if (!obs) continue;
          insert.run(
            rec.contentId,
            obs.evidenceFingerprint,
            obs.state,
            obs.risk,
            obs.scannerVersion,
            obs.contributorHash,
            obs.firstSeenAt,
            obs.count,
            JSON.stringify(obs.evidence),
          );
        } catch {
          // skip corrupt/legacy-shape record
        }
      }
      getDb().prepare('INSERT OR REPLACE INTO content_intel_evidence_migration (id, ran_at) VALUES (1, ?)').run(Date.now());
    }

    if (!getDb().prepare('SELECT ran_at FROM content_intel_evidence_recompute WHERE id = 1').get()) {
      recomputeEvidenceFingerprints();
      getDb().prepare('INSERT OR REPLACE INTO content_intel_evidence_recompute (id, ran_at) VALUES (1, ?)').run(Date.now());
    }
  } catch {
    // best-effort — a failed migration must never break a contribution
  }
}

// ─── Pool store (SQLite + memory cache) ──────────────────────────────────────

const memoryPool = new Map<string, EvidenceObservation[]>();

let migrationChecked = false;

function ensureMigration(): void {
  if (migrationChecked) return;
  migrationChecked = true;
  runEvidencePoolMigration();
}

/**
 * Drop the whole evidence pool (memory + SQLite) and reset the migration
 * markers. Used by tests for hermetic runs and available as an operational reset.
 */
export function clearEvidencePool(): void {
  memoryPool.clear();
  migrationChecked = false;
  try {
    getDb().prepare('DELETE FROM content_intel_evidence').run();
    getDb().prepare('DELETE FROM content_intel_evidence_migration').run();
    getDb().prepare('DELETE FROM content_intel_evidence_recompute').run();
  } catch {
    // best-effort
  }
}

const EVIDENCE_SELECT_COLUMNS = `content_id, evidence_fingerprint, state, risk, scanner_version, contributor_hash, first_seen_at, count, evidence_json, signals_json, ecosystem, package_name, package_version, package_hash, package_identity, package_identity_hash`;

function observationFromRow(r: Record<string, unknown>): EvidenceObservation {
  const identity = r.package_identity_hash
    ? {
        ecosystem: (r.ecosystem as string) ?? '',
        package: (r.package_name as string) ?? '',
        version: r.package_version ? (r.package_version as string) : undefined,
        packageHash: r.package_hash ? (r.package_hash as string) : undefined,
        packageIdentity: r.package_identity as string,
        packageIdentityHash: r.package_identity_hash as string,
      }
    : undefined;
  return {
    contentId: r.content_id as string,
    evidenceFingerprint: r.evidence_fingerprint as string,
    state: r.state as ContentIntelVerdict,
    risk: r.risk as RiskBand,
    scannerVersion: r.scanner_version as string,
    contributorHash: r.contributor_hash as string,
    firstSeenAt: r.first_seen_at as number,
    count: r.count as number,
    evidence: JSON.parse(r.evidence_json as string) as ContentIntelEvidence,
    signals: r.signals_json ? (JSON.parse(r.signals_json as string) as string[]) : [],
    identity: identity as ResolvedPackageIdentity | undefined,
  };
}

/** All observations for a content_id (memory cache, SQLite backstop). */
export function getEvidenceObservations(contentId: string): EvidenceObservation[] {
  ensureMigration();
  const cached = memoryPool.get(contentId);
  if (cached) return cached;
  let rows: EvidenceObservation[] = [];
  try {
    const raw = getDb()
      .prepare(
        `SELECT ${EVIDENCE_SELECT_COLUMNS}
           FROM content_intel_evidence
          WHERE content_id = ?`,
      )
      .all(contentId) as Array<Record<string, unknown>>;
    rows = raw.map(observationFromRow);
  } catch {
    rows = [];
  }
  memoryPool.set(contentId, rows);
  return rows;
}

/** True when the dedupe key (contentId, evidenceFingerprint, state) exists. */
export function hasEvidenceObservation(contentId: string, evidenceFingerprint: string, state: ContentIntelState): boolean {
  return getEvidenceObservations(contentId).some((o) => o.evidenceFingerprint === evidenceFingerprint && o.state === state);
}

/**
 * Persist a NEW observation (dedupe-guarded). Never overwrites an existing
 * dedupe-key row — an identical observation is a no-op. Oldest rows are evicted
 * past MAX_OBSERVATIONS_PER_CONTENT to bound growth.
 */
export function addEvidenceObservation(
  contentId: string,
  observation: Omit<EvidenceObservation, 'contentId'>,
): void {
  ensureMigration();
  const existing = getEvidenceObservations(contentId);
  if (existing.some((o) => o.evidenceFingerprint === observation.evidenceFingerprint && o.state === observation.state)) {
    return;
  }
  const full: EvidenceObservation = { contentId, ...observation };
  const resolved = full.identity ?? null;
  const signals = canonicalSignals(full.signals);
  full.signals = signals.length > 0 ? signals : undefined;
  const next = [...existing, full];
  if (next.length > MAX_OBSERVATIONS_PER_CONTENT) {
    const sorted = [...next].sort((a, b) => a.firstSeenAt - b.firstSeenAt);
    const evicted = sorted.slice(0, next.length - MAX_OBSERVATIONS_PER_CONTENT);
    const keep = sorted.slice(next.length - MAX_OBSERVATIONS_PER_CONTENT);
    memoryPool.set(contentId, keep);
    for (const o of evicted) {
      try {
        getDb()
          .prepare('DELETE FROM content_intel_evidence WHERE content_id = ? AND evidence_fingerprint = ? AND state = ?')
          .run(o.contentId, o.evidenceFingerprint, o.state);
      } catch {
        // best-effort
      }
    }
  } else {
    memoryPool.set(contentId, next);
  }
  try {
    getDb()
      .prepare(
        `INSERT OR REPLACE INTO content_intel_evidence
           (content_id, evidence_fingerprint, state, risk, scanner_version, contributor_hash, first_seen_at, count, evidence_json,
            signals_json, ecosystem, package_name, package_version, package_hash, package_identity, package_identity_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        contentId,
        full.evidenceFingerprint,
        full.state,
        full.risk,
        full.scannerVersion,
        full.contributorHash,
        full.firstSeenAt,
        full.count,
        JSON.stringify(full.evidence),
        full.signals && full.signals.length > 0 ? JSON.stringify(full.signals) : null,
        resolved?.ecosystem ?? null,
        resolved?.package ?? null,
        resolved?.version ?? null,
        resolved?.packageHash ?? null,
        resolved?.packageIdentity ?? null,
        resolved?.packageIdentityHash ?? null,
      );
  } catch {
    // best-effort
  }
}

// ─── Dependency indexing (N3.2) ─────────────────────────────────────────────

/**
 * All observations that carry a given package identity hash
 * (`sha256(ecosystem/package@version)`), across content ids. Used to correlate
 * findings for the same dependency reported by different clients. SQLite query
 * (backed by the package_identity_hash index), with an in-memory fallback.
 */
export function getObservationsByPackage(packageIdentityHash: string): EvidenceObservation[] {
  ensureMigration();
  try {
    const raw = getDb()
      .prepare(`SELECT ${EVIDENCE_SELECT_COLUMNS} FROM content_intel_evidence WHERE package_identity_hash = ?`)
      .all(packageIdentityHash) as Array<Record<string, unknown>>;
    return raw.map(observationFromRow);
  } catch {
    const out: EvidenceObservation[] = [];
    for (const list of memoryPool.values()) {
      for (const o of list) {
        if (o.identity?.packageIdentityHash === packageIdentityHash) out.push(o);
      }
    }
    return out;
  }
}

export interface PackageIdentityInfo {
  packageIdentity: string;
  packageIdentityHash: string;
  ecosystem?: string;
  packageName?: string;
  packageVersion?: string;
  packageHash?: string;
}

/**
 * Every observation in the evidence pool (read-only), across all content ids.
 * Backed by SQLite with an in-memory fallback. Used by read-only dashboard
 * aggregation — never mutates the pool.
 */
export function getAllEvidenceObservations(): EvidenceObservation[] {
  ensureMigration();
  try {
    const raw = getDb()
      .prepare(`SELECT ${EVIDENCE_SELECT_COLUMNS} FROM content_intel_evidence ORDER BY first_seen_at ASC`)
      .all() as Array<Record<string, unknown>>;
    return raw.map(observationFromRow);
  } catch {
    const out: EvidenceObservation[] = [];
    for (const list of memoryPool.values()) out.push(...list);
    return out;
  }
}

/** Distinct package identities observed for one content_id (pool-derived). */
export function getPackageIdentitiesForContent(contentId: string): PackageIdentityInfo[] {
  const seen = new Map<string, PackageIdentityInfo>();
  for (const o of getEvidenceObservations(contentId)) {
    if (!o.identity) continue;
    if (seen.has(o.identity.packageIdentityHash)) continue;
    seen.set(o.identity.packageIdentityHash, {
      packageIdentity: o.identity.packageIdentity,
      packageIdentityHash: o.identity.packageIdentityHash,
      ecosystem: o.identity.ecosystem,
      packageName: o.identity.package,
      packageVersion: o.identity.version,
      packageHash: o.identity.packageHash,
    });
  }
  return [...seen.values()];
}
