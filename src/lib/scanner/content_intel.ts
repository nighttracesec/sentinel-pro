/**
 * Sentinel: Content-Intelligence Cache (identity-based, signed)
 *
 * The registry-intel layer answers "what does this package's published manifest
 * contain?" The reputation cache (`reputation_cache.ts`) keys on `name@version`.
 * This module keys on what the artifact IS — the sha512 of its bytes, derived
 * from the registry's own `dist.integrity` SRI — so the SAME published content
 * is analyzed once and its verdict is shared wherever that content reappears,
 * under any package name (the ChainDrop publish→depublish→republish pattern).
 *
 * Records are SIGNED (HMAC-SHA256 over a canonical payload, `timingSafeEqual` on
 * read): a tampered or corrupted row is treated as a miss and can never flip a
 * verdict. `scannerVersion` is part of the payload, so a scanner/rules upgrade
 * invalidates every cached verdict at once.
 *
 * Multi-tenant by design: verdicts are global shared intelligence, not scoped to
 * a tenant. The cache never decides — a miss only means "analyze again".
 *
 * Gate: disabled with `SENTINEL_CONTENT_INTEL=0` or when the HMAC key
 * `SENTINEL_CONTENT_INTEL_KEY` (≥ 32 bytes, or 64 hex chars) is unset — an
 * unsigned cache is never trusted. `SENTINEL_CONTENT_INTEL_DB_DIR` overrides the
 * database location. `SENTINEL_CONTENT_INTEL_VERSION` overrides the payload
 * version for deterministic tests.
 */

import crypto from 'crypto';
import { getDb } from '@/lib/local-db';
import { emit } from './content_intel_telemetry';
import type { RegistryManifestAlert, RegistryManifestDeltaAlert } from './registry_manifest';

// ─── Constants ───────────────────────────────────────────────────────────────

export const CONTENT_ID_PREFIX = 'sha512:';
export const DEFAULT_CONTENT_INTEL_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MEMORY_TTL_MS = 60 * 60 * 1000;
const MAX_MEMORY_ENTRIES = 500;
const MAX_SEEN_REPO_KEYS = 64;
const MAX_HISTORY_ENTRIES = 32;

export const CONTENT_INTEL_SCANNER_VERSION: string = (() => {
  if (process.env.SENTINEL_CONTENT_INTEL_VERSION) return process.env.SENTINEL_CONTENT_INTEL_VERSION;
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return String(require('../../../package.json').version ?? 'dev');
  } catch {
    return 'dev';
  }
})();

// ─── Identity ────────────────────────────────────────────────────────────────

const SRI_RE = /^([A-Za-z0-9_-]+)-([A-Za-z0-9+/=]+)$/;

/**
 * Normalize a registry SRI (`sha512-<base64>` — npm's `dist.integrity`) or an
 * already-canonical `sha512:<hex>` into the canonical content id. Returns null
 * for empty/malformed values or non-sha512 algorithms.
 */
export function normalizeIntegrity(integrity: string | null | undefined): string | null {
  if (!integrity) return null;
  const raw = String(integrity).trim();
  if (raw.startsWith(CONTENT_ID_PREFIX)) {
    const hex = raw.slice(CONTENT_ID_PREFIX.length);
    return /^[0-9a-fA-F]{128}$/.test(hex) ? CONTENT_ID_PREFIX + hex.toLowerCase() : null;
  }
  const m = SRI_RE.exec(raw);
  if (!m) return null;
  if (m[1].toLowerCase() !== 'sha512') return null;
  try {
    const hex = Buffer.from(m[2], 'base64').toString('hex');
    return hex.length === 128 ? CONTENT_ID_PREFIX + hex : null;
  } catch {
    return null;
  }
}

export const deriveContentId = normalizeIntegrity;

// ─── Gate ────────────────────────────────────────────────────────────────────

/** HMAC key for signed records, or null when the cache must stay disabled. */
export function contentIntelKey(): Buffer | null {
  if (process.env.SENTINEL_CONTENT_INTEL === '0') return null;
  const raw = process.env.SENTINEL_CONTENT_INTEL_KEY;
  if (!raw) return null;
  const trimmed = raw.trim();
  if (/^[0-9a-f]{64}$/i.test(trimmed)) return Buffer.from(trimmed, 'hex');
  const bytes = Buffer.from(raw, 'utf8');
  return bytes.length >= 32 ? bytes : null;
}

export function isContentIntelEnabled(): boolean {
  return contentIntelKey() !== null;
}

// ─── State machine ───────────────────────────────────────────────────────────

export type ContentIntelState = 'UNKNOWN' | 'SCANNING' | 'KNOWN_SAFE' | 'SUSPICIOUS' | 'MALICIOUS' | 'REVOKED';
export type ContentIntelEvent = 'scan_started' | 'verdict_safe' | 'verdict_suspicious' | 'verdict_malicious' | 'revoke' | 'rescan';

const TRANSITIONS: Record<ContentIntelState, Partial<Record<ContentIntelEvent, ContentIntelState>>> = {
  UNKNOWN: { scan_started: 'SCANNING', verdict_safe: 'KNOWN_SAFE', verdict_suspicious: 'SUSPICIOUS', verdict_malicious: 'MALICIOUS' },
  SCANNING: { verdict_safe: 'KNOWN_SAFE', verdict_suspicious: 'SUSPICIOUS', verdict_malicious: 'MALICIOUS' },
  KNOWN_SAFE: { rescan: 'SCANNING', revoke: 'REVOKED' },
  SUSPICIOUS: { rescan: 'SCANNING', revoke: 'REVOKED' },
  MALICIOUS: { rescan: 'SCANNING', revoke: 'REVOKED' },
  REVOKED: { rescan: 'SCANNING' },
};

export function nextState(state: ContentIntelState, event: ContentIntelEvent): ContentIntelState {
  const target = TRANSITIONS[state]?.[event];
  if (!target) throw new Error(`Invalid content-intel transition: ${state} + ${event}`);
  return target;
}

export function verdictEventForState(state: ContentIntelVerdict): ContentIntelEvent {
  if (state === 'KNOWN_SAFE') return 'verdict_safe';
  if (state === 'SUSPICIOUS') return 'verdict_suspicious';
  return 'verdict_malicious';
}

export function stateFromRisk(risk: RiskBand): ContentIntelVerdict {
  if (risk === 'critical') return 'MALICIOUS';
  if (risk === 'high' || risk === 'medium') return 'SUSPICIOUS';
  return 'KNOWN_SAFE';
}

export function isDecisiveState(state: ContentIntelState): boolean {
  return state === 'KNOWN_SAFE' || state === 'SUSPICIOUS' || state === 'MALICIOUS';
}

/**
 * Reduce a registry-analysis result to a single risk band: the strongest alert
 * wins, with takeover signals (new lifecycle hook) carrying the most weight.
 */
export function riskFromRegistryEvidence(
  alerts: RegistryManifestAlert[],
  deltas: RegistryManifestDeltaAlert[],
): 'critical' | 'high' | 'medium' | 'low' {
  const all = [...alerts, ...deltas];
  if (all.some((a) => a.severity === 'CRITICAL' && a.riskLevel >= 9)) return 'critical';
  if (all.some((a) => a.severity === 'CRITICAL' || a.severity === 'HIGH' || a.riskLevel >= 7)) return 'high';
  if (all.some((a) => a.severity === 'MEDIUM' || a.riskLevel >= 4)) return 'medium';
  return 'low';
}

// ─── Record ──────────────────────────────────────────────────────────────────

export interface ContentIntelEvidence {
  risk: RiskBand;
  manifestHash: string;
  alerts: RegistryManifestAlert[];
  deltas: RegistryManifestDeltaAlert[];
}

export interface ContentIntelRecord {
  contentId: string;
  state: ContentIntelState;
  stateSince: number;
  firstSeen: number;
  lastSeen: number;
  seenInRepoCount: number;
  seenRepoKeys: string[];
  scannerVersion: string;
  /** true when the identity came from a well-formed registry SRI. */
  verified: boolean;
  evidence: ContentIntelEvidence;
  signer: string;
  signature: string;
  /** Per-analysis snapshots — how knowledge about this content evolved. */
  evidenceHistory: EvidenceSnapshot[];
  revalidationHistory: RevalidationEvent[];
  confidenceHistory: ConfidencePoint[];
}

export type RiskBand = 'critical' | 'high' | 'medium' | 'low';
export type ContentIntelVerdict = 'KNOWN_SAFE' | 'SUSPICIOUS' | 'MALICIOUS';
export type RevalidationTrigger =
  | 'first_analysis'
  | 'reanalysis'
  | 'scanner_upgrade'
  | 'ttl_expiry'
  | 'revocation'
  /** Unverified canonical upgraded only after ≥ MIN_CORROBORATION distinct contributors. */
  | 'corroborated';

/** A per-analysis snapshot of what one scanner version saw for this content. */
export interface EvidenceSnapshot {
  at: number;
  scannerVersion: string;
  state: ContentIntelVerdict;
  risk: RiskBand;
  confidence: number;
  alertCount: number;
  deltaCount: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  /** lifecycle-hook takeover signal (e.g. EVOLUTION_NEW_LIFECYCLE_HOOK). */
  takeover: boolean;
}

/** When and why a verdict was (re-)produced, and what it changed from/to. */
export interface RevalidationEvent {
  at: number;
  trigger: RevalidationTrigger;
  from: ContentIntelState;
  to: ContentIntelState;
  scannerVersion: string;
}

export interface ConfidencePoint {
  at: number;
  scannerVersion: string;
  state: ContentIntelVerdict;
  confidence: number;
}

const SEVERITY_WEIGHT: Record<RegistryManifestAlert['severity'], number> = {
  CRITICAL: 1,
  HIGH: 0.75,
  MEDIUM: 0.5,
  WARNING: 0.25,
  INFO: 0.1,
};

const clamp01 = (v: number): number => Math.max(0, Math.min(1, v));

/**
 * Heuristic proxy for how strongly the available evidence supports a verdict
 * (0..1). NOT the Sentinel Confidence Scorer (Core roadmap Phase 5) — a
 * documented stand-in so the record shape already carries a confidence signal.
 * Signals push toward the verdict for SUSPICIOUS/MALICIOUS and erode KNOWN_SAFE.
 */
export function confidenceFromEvidence(
  state: ContentIntelVerdict,
  alerts: RegistryManifestAlert[],
  deltas: RegistryManifestDeltaAlert[],
): number {
  const score = clamp01(
    [...alerts, ...deltas].reduce((acc, a) => acc + SEVERITY_WEIGHT[a.severity] * clamp01(a.riskLevel / 10), 0),
  );
  if (state === 'KNOWN_SAFE') return Math.max(0.05, 0.5 - score * 0.45);
  return Math.min(0.98, (state === 'MALICIOUS' ? 0.5 : 0.3) + score * 0.45);
}

function countSeverity(items: Array<RegistryManifestAlert | RegistryManifestDeltaAlert>, severity: RegistryManifestAlert['severity']): number {
  return items.filter((a) => a.severity === severity).length;
}

/** Backfill history arrays on records persisted before the history model. */
export function normalizeRecord(rec: ContentIntelRecord): ContentIntelRecord {
  return {
    ...rec,
    evidenceHistory: rec.evidenceHistory ?? [],
    revalidationHistory: rec.revalidationHistory ?? [],
    confidenceHistory: rec.confidenceHistory ?? [],
  };
}

function appendHistory<T>(history: T[] | undefined, entry: T): T[] {
  return [...(history ?? []), entry].slice(-MAX_HISTORY_ENTRIES);
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      out[k] = sortKeys((value as Record<string, unknown>)[k]);
    }
    return out;
  }
  return value;
}

/** Canonical, key-sorted JSON of everything except the signature. */
export function canonicalizeRecordPayload(rec: ContentIntelRecord | Omit<ContentIntelRecord, 'signature'>): string {
  const rest: Record<string, unknown> = { ...rec };
  delete rest.signature;
  return JSON.stringify(sortKeys(rest));
}

export function signRecord(rec: Omit<ContentIntelRecord, 'signature'>, key: Buffer, signer: string): ContentIntelRecord {
  const base: Omit<ContentIntelRecord, 'signature'> = { ...rec, signer };
  const signature = crypto.createHmac('sha256', key).update(canonicalizeRecordPayload(base)).digest('hex');
  return { ...base, signature };
}

export function verifyRecord(rec: ContentIntelRecord, key: Buffer): boolean {
  if (!rec.signature || !key.length) return false;
  const expected = crypto.createHmac('sha256', key).update(canonicalizeRecordPayload(rec)).digest('hex');
  const a = Buffer.from(expected, 'hex');
  const b = Buffer.from(rec.signature, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function touchRecord(rec: ContentIntelRecord, repoKey: string | undefined, now?: number): ContentIntelRecord {
  const t = now ?? Date.now();
  const updated: ContentIntelRecord = { ...rec, lastSeen: t };
  if (repoKey && !updated.seenRepoKeys.includes(repoKey)) {
    updated.seenRepoKeys = [...updated.seenRepoKeys, repoKey].slice(-MAX_SEEN_REPO_KEYS);
    updated.seenInRepoCount += 1;
  }
  return updated;
}

/** Build the next record for a verdict, preserving first-seen / seen-in-repos history. */
export function applyVerdict(
  existing: ContentIntelRecord | null,
  opts: {
    contentId: string;
    state: ContentIntelVerdict;
    scannerVersion: string;
    verified: boolean;
    evidence: ContentIntelEvidence;
    now?: number;
    repoKey?: string;
    trigger?: RevalidationTrigger;
  },
): ContentIntelRecord {
  const event = verdictEventForState(opts.state);
  let target: ContentIntelState;
  if (!existing) {
    target = nextState('UNKNOWN', event);
  } else if (isDecisiveState(existing.state)) {
    // Re-verdict: a decisive record may be re-affirmed (TTL refresh) or
    // corrected in place by a fresh analysis — the rescan ceremony is not
    // needed to re-confirm what the analysis already decided.
    target = opts.state;
  } else if (existing.state === 'REVOKED') {
    // A fresh analysis is a rescan: REVOKED → SCANNING → verdict. Revocation is
    // never permanent — content can be re-verified after a depublish/abuse feed.
    target = nextState(nextState(existing.state, 'rescan'), event);
  } else {
    target = nextState(existing.state, event);
  }
  const now = opts.now ?? Date.now();
  const trigger: RevalidationTrigger = !existing
    ? 'first_analysis'
    : opts.trigger ?? (existing.scannerVersion !== opts.scannerVersion ? 'scanner_upgrade' : 'reanalysis');
  const snapshot: EvidenceSnapshot = {
    at: now,
    scannerVersion: opts.scannerVersion,
    state: opts.state,
    risk: opts.evidence.risk,
    confidence: confidenceFromEvidence(opts.state, opts.evidence.alerts, opts.evidence.deltas),
    alertCount: opts.evidence.alerts.length,
    deltaCount: opts.evidence.deltas.length,
    critical: countSeverity(opts.evidence.alerts, 'CRITICAL') + countSeverity(opts.evidence.deltas, 'CRITICAL'),
    high: countSeverity(opts.evidence.alerts, 'HIGH') + countSeverity(opts.evidence.deltas, 'HIGH'),
    medium: countSeverity(opts.evidence.alerts, 'MEDIUM') + countSeverity(opts.evidence.deltas, 'MEDIUM'),
    low:
      countSeverity(opts.evidence.alerts, 'WARNING') +
      countSeverity(opts.evidence.alerts, 'INFO') +
      countSeverity(opts.evidence.deltas, 'WARNING') +
      countSeverity(opts.evidence.deltas, 'INFO'),
    takeover: opts.evidence.deltas.some((d) => d.type === 'EVOLUTION_NEW_LIFECYCLE_HOOK'),
  };
  const fresh: ContentIntelRecord = {
    contentId: opts.contentId,
    state: target,
    stateSince: now,
    firstSeen: now,
    lastSeen: now,
    seenInRepoCount: opts.repoKey ? 1 : 0,
    seenRepoKeys: opts.repoKey ? [opts.repoKey] : [],
    scannerVersion: opts.scannerVersion,
    verified: opts.verified,
    evidence: opts.evidence,
    evidenceHistory: appendHistory(existing?.evidenceHistory, snapshot),
    revalidationHistory: appendHistory(existing?.revalidationHistory, {
      at: now,
      trigger,
      from: existing?.state ?? 'UNKNOWN',
      to: target,
      scannerVersion: opts.scannerVersion,
    }),
    confidenceHistory: appendHistory(existing?.confidenceHistory, {
      at: now,
      scannerVersion: opts.scannerVersion,
      state: opts.state,
      confidence: snapshot.confidence,
    }),
    signer: '',
    signature: '',
  };
  const base = existing
    ? { ...fresh, firstSeen: existing.firstSeen, seenInRepoCount: existing.seenInRepoCount, seenRepoKeys: existing.seenRepoKeys }
    : fresh;
  return opts.repoKey ? touchRecord(base, opts.repoKey, now) : base;
}

/** REVOKED marker for a future intelligence feed (e.g. content depublished after a SAFE verdict). */
export function revokedRecord(existing: ContentIntelRecord, scannerVersion: string, now?: number): ContentIntelRecord {
  const t = now ?? Date.now();
  const state = nextState(existing.state, 'revoke');
  return {
    ...existing,
    state,
    stateSince: t,
    lastSeen: t,
    scannerVersion,
    revalidationHistory: appendHistory(existing.revalidationHistory, {
      at: t,
      trigger: 'revocation',
      from: existing.state,
      to: state,
      scannerVersion,
    }),
  };
}

/** A decisive verdict usable without re-analysis. */
export function needsRevalidation(
  rec: ContentIntelRecord,
  currentScannerVersion: string,
  maxAgeMs?: number,
  now: number = Date.now(),
): boolean {
  if (!isDecisiveState(rec.state)) return true;
  if (rec.scannerVersion !== currentScannerVersion) return true;
  if (maxAgeMs && now - rec.stateSince > maxAgeMs) return true;
  return false;
}

/** A cached verdict counts as a hit only when its identity was well-formed and it is still valid. */
export function isContentIntelHit(
  rec: ContentIntelRecord | null,
  currentScannerVersion: string,
  maxAgeMs?: number,
  now?: number,
): boolean {
  if (!rec) return false;
  if (!rec.verified) return false;
  if (needsRevalidation(rec, currentScannerVersion, maxAgeMs, now)) return false;
  return true;
}

// ─── Store (SQLite + memory fallback) ────────────────────────────────────────

const memoryCache = new Map<string, { rec: ContentIntelRecord; storedAt: number }>();

function putRecord(rec: ContentIntelRecord): void {
  memoryCache.set(rec.contentId, { rec, storedAt: Date.now() });
  if (memoryCache.size > MAX_MEMORY_ENTRIES) {
    const oldest = [...memoryCache.entries()].sort((a, b) => a[1].storedAt - b[1].storedAt);
    for (const [k] of oldest.slice(0, memoryCache.size - MAX_MEMORY_ENTRIES)) memoryCache.delete(k);
  }
  try {
    getDb().prepare(
      `INSERT OR REPLACE INTO content_intel (content_id, record_json, state, updated_at)
       VALUES (?, ?, ?, ?)`,
    ).run(rec.contentId, JSON.stringify(rec), rec.state, rec.lastSeen);
  } catch {
    // Cache is best-effort — never fail a scan over a cache write.
  }
}

function readRecord(contentId: string): ContentIntelRecord | null {
  try {
    const row = getDb().prepare('SELECT record_json FROM content_intel WHERE content_id = ?').get(contentId) as
      | { record_json: string }
      | undefined;
    if (!row) return null;
    return JSON.parse(row.record_json) as ContentIntelRecord;
  } catch {
    return null;
  }
}

/**
 * Drop all cached verdicts (memory + SQLite). Used by tests for hermetic runs.
 */
export function clearContentIntelCache(): void {
  memoryCache.clear();
  try {
    getDb().prepare('DELETE FROM content_intel').run();
  } catch {
    // best-effort
  }
}

/**
 * Look up a record by content identity. A row that fails signature verification
 * is deleted and reported as a miss — a corrupted cache can never flip a verdict.
 */
export function lookupContentIntel(contentId: string): ContentIntelRecord | null {
  const key = contentIntelKey();
  if (!key) return null;

  const mem = memoryCache.get(contentId);
  if (mem) {
    if (Date.now() - mem.storedAt < MEMORY_TTL_MS) {
      if (verifyRecord(mem.rec, key)) return normalizeRecord(mem.rec);
      emit('cache_false_hit');
      memoryCache.delete(contentId);
      return null;
    }
    memoryCache.delete(contentId);
  }

  const rec = readRecord(contentId);
  if (!rec) return null;
  if (!verifyRecord(rec, key)) {
    try {
      getDb().prepare('DELETE FROM content_intel WHERE content_id = ?').run(contentId);
    } catch {
      // best-effort
    }
    emit('cache_false_hit');
    return null;
  }
  const normalized = normalizeRecord(rec);
  memoryCache.set(contentId, { rec: normalized, storedAt: Date.now() });
  return normalized;
}

/** Record a verdict (transitioning any existing record via the state machine). */
export function recordContentIntel(opts: {
  contentId: string;
  state: ContentIntelVerdict;
  evidence: ContentIntelEvidence;
  verified?: boolean;
  repoKey?: string;
  now?: number;
  scannerVersion?: string;
  trigger?: RevalidationTrigger;
}): ContentIntelRecord | null {
  const key = contentIntelKey();
  if (!key) return null;
  const existing = lookupContentIntel(opts.contentId);
  const rec = signRecord(
    applyVerdict(existing, {
      contentId: opts.contentId,
      state: opts.state,
      scannerVersion: opts.scannerVersion ?? CONTENT_INTEL_SCANNER_VERSION,
      verified: opts.verified ?? true,
      evidence: opts.evidence,
      now: opts.now,
      repoKey: opts.repoKey,
      trigger: opts.trigger,
    }),
    key,
    'sentinel-cloud',
  );
  putRecord(rec);
  const last = rec.revalidationHistory[rec.revalidationHistory.length - 1];
  if (last) {
    if (last.trigger === 'first_analysis') emit('new_content');
    else {
      emit('revalidation');
      if (last.trigger === 'scanner_upgrade') emit('scanner_upgrade');
      else if (last.trigger === 'ttl_expiry') emit('ttl_expiry');
    }
  }
  return rec;
}

/** Record that this content was seen in another repo (cross-tenant visibility). */
export function touchContentIntel(contentId: string, repoKey?: string): ContentIntelRecord | null {
  const key = contentIntelKey();
  if (!key) return null;
  const existing = lookupContentIntel(contentId);
  if (!existing) return null;
  const touched = signRecord(touchRecord(existing, repoKey), key, 'sentinel-cloud');
  putRecord(touched);
  return touched;
}

/** Mark content as revoked (future depublish/abuse feed) — never served as a hit until re-verified. */
export function revokeContentIntel(contentId: string, now?: number): ContentIntelRecord | null {
  const key = contentIntelKey();
  if (!key) return null;
  const existing = lookupContentIntel(contentId);
  if (!existing) return null;
  const revoked = signRecord(revokedRecord(existing, CONTENT_INTEL_SCANNER_VERSION, now), key, 'sentinel-cloud');
  putRecord(revoked);
  emit('revocation');
  return revoked;
}
