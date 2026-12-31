/**
 * Sentinel: Content-intel contribution telemetry (Cloud Intelligence API)
 *
 * Daily buckets (last 90 days) of aggregated outcomes for intelligence
 * contributions: applied verdicts, each rejection reason, a latency
 * distribution, and a distinct-contributor count. Only AGGREGATED counters and
 * a per-day latency sample array (capped, no content ids) are stored — never
 * content identities, manifest text, or subject ids (only a sha256 hash of the
 * subject id is held in a capped in-memory set for the distinct count, and the
 * hash itself is never written to disk) — so this data is safe to expose on the
 * internal admin stats endpoint.
 */

import crypto from 'crypto';
import { getDb } from '@/lib/local-db';

export type ContributionRejectionReason =
  | 'downgrade-rejected'
  | 'revoked-content'
  | 'verified-record'
  | 'invalid'
  | 'disabled'
  | 'duplicate'
  | 'pending-corroboration';

export interface ContributionTelemetrySample {
  applied: boolean;
  reason?: ContributionRejectionReason;
  durationMs?: number;
  /** Hashed (sha256) before any tracking — never persisted raw. */
  subjectId?: string;
  /** True when the canonical was upgraded via corroboration (subset of applied). */
  corroborated?: boolean;
  /** True when a NEW observation survived in the evidence pool. */
  uniqueEvidence?: boolean;
  /** N3.2: the contribution carried normalized signals. */
  withSignals?: boolean;
  /** N3.2: the contribution carried a package identity. */
  withIdentity?: boolean;
}

/** One chartable point per day in the window (zero-filled). */
export interface ContributionDailyPoint {
  day: string;
  total: number;
  applied: number;
  rejectedDowngrade: number;
  rejectedRevoked: number;
  rejectedVerified: number;
  rejectedInvalid: number;
  disabled: number;
  duplicate: number;
  pendingCorroboration: number;
  uniqueEvidence: number;
  corroborated: number;
  withSignals: number;
  withIdentity: number;
}

export interface ContributionTelemetrySnapshot {
  windowDays: number;
  total: number;
  applied: number;
  rejectedDowngrade: number;
  rejectedRevoked: number;
  rejectedVerified: number;
  rejectedInvalid: number;
  disabled: number;
  duplicate: number;
  pendingCorroboration: number;
  uniqueEvidence: number;
  corroborated: number;
  withSignals: number;
  withIdentity: number;
  avgDurationMs: number;
  p95DurationMs: number;
  dailySeries: ContributionDailyPoint[];
  distinctContributors: number;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_WINDOW_DAYS = 90;
const MAX_DURATION_SAMPLES = 4096;
const MAX_CONTRIBUTOR_IDS = 4096;

interface DayBucket {
  total: number;
  applied: number;
  rejectedDowngrade: number;
  rejectedRevoked: number;
  rejectedVerified: number;
  rejectedInvalid: number;
  disabled: number;
  duplicate: number;
  pendingCorroboration: number;
  uniqueEvidence: number;
  corroborated: number;
  withSignals: number;
  withIdentity: number;
  totalDurationMs: number;
  durationSamples: number;
  /** Capped per-day latency sample array (aggregated, never per-contentId). */
  durations: number[];
}

function emptyBucket(): DayBucket {
  return {
    total: 0,
    applied: 0,
    rejectedDowngrade: 0,
    rejectedRevoked: 0,
    rejectedVerified: 0,
    rejectedInvalid: 0,
    disabled: 0,
    duplicate: 0,
    pendingCorroboration: 0,
    uniqueEvidence: 0,
    corroborated: 0,
    withSignals: 0,
    withIdentity: 0,
    totalDurationMs: 0,
    durationSamples: 0,
    durations: [],
  };
}

const memoryBuckets = new Map<string, DayBucket>();

/** Hashed subject ids seen per day (capped, in-memory only — never persisted). */
const contributorsByDay = new Map<string, Set<string>>();

function dayKey(at: number = Date.now()): string {
  return new Date(at).toISOString().slice(0, 10);
}

function isWithinWindow(day: string, nowMs: number, windowDays: number): boolean {
  const earliest = new Date(nowMs - (windowDays - 1) * DAY_MS).toISOString().slice(0, 10);
  return day >= earliest;
}

let currentDay = dayKey();
let loaded = false;

function ensureLoaded(): void {
  if (loaded) return;
  loaded = true;
  try {
    const rows = getDb()
      .prepare('SELECT day, stats_json FROM content_intel_contributions')
      .all() as Array<{ day: string; stats_json: string }>;
    const now = Date.now();
    for (const row of rows) {
      if (memoryBuckets.has(row.day) || !isWithinWindow(row.day, now, MAX_WINDOW_DAYS)) continue;
      try {
        const parsed = JSON.parse(row.stats_json) as Partial<DayBucket>;
        if (parsed && typeof parsed.total === 'number') {
          memoryBuckets.set(row.day, {
            ...emptyBucket(),
            ...parsed,
            durations: Array.isArray(parsed.durations) ? parsed.durations.slice(0, MAX_DURATION_SAMPLES) : [],
          });
        }
      } catch {
        // skip corrupt row
      }
    }
  } catch {
    // best-effort — telemetry must never break a contribution
  }
}

function persistDay(day: string): void {
  const bucket = memoryBuckets.get(day);
  if (!bucket) return;
  try {
    getDb().prepare('INSERT OR REPLACE INTO content_intel_contributions (day, stats_json) VALUES (?, ?)').run(day, JSON.stringify(bucket));
  } catch {
    // best-effort
  }
}

/** Reset memory + persisted contribution buckets (tests / admin reset). */
export function clearContentIntelContributionTelemetry(): void {
  memoryBuckets.clear();
  contributorsByDay.clear();
  loaded = true;
  try {
    getDb().prepare('DELETE FROM content_intel_contributions').run();
  } catch {
    // best-effort
  }
}

/**
 * Record a contribution outcome. Best-effort: never throws, even when the db is
 * closed or rejects. `at` is overridable for deterministic window tests.
 */
export function recordContributionTelemetry(sample: ContributionTelemetrySample, at: number = Date.now()): void {
  try {
    ensureLoaded();
    const day = dayKey(at);
    if (!isWithinWindow(day, Date.now(), MAX_WINDOW_DAYS)) return;
    if (day !== currentDay) {
      persistDay(currentDay);
      currentDay = day;
    }
    let bucket = memoryBuckets.get(day);
    if (!bucket) {
      bucket = emptyBucket();
      memoryBuckets.set(day, bucket);
    }
    bucket.total += 1;
    if (sample.applied) bucket.applied += 1;
    else if (sample.reason === 'downgrade-rejected') bucket.rejectedDowngrade += 1;
    else if (sample.reason === 'revoked-content') bucket.rejectedRevoked += 1;
    else if (sample.reason === 'verified-record') bucket.rejectedVerified += 1;
    else if (sample.reason === 'invalid') bucket.rejectedInvalid += 1;
    else if (sample.reason === 'disabled') bucket.disabled += 1;
    else if (sample.reason === 'duplicate') bucket.duplicate += 1;
    else if (sample.reason === 'pending-corroboration') bucket.pendingCorroboration += 1;
    else bucket.rejectedInvalid += 1;
    if (sample.corroborated) bucket.corroborated += 1;
    if (sample.uniqueEvidence) bucket.uniqueEvidence += 1;
    if (sample.withSignals) bucket.withSignals += 1;
    if (sample.withIdentity) bucket.withIdentity += 1;
    if (typeof sample.durationMs === 'number' && Number.isFinite(sample.durationMs)) {
      bucket.totalDurationMs += sample.durationMs;
      bucket.durationSamples += 1;
      if (bucket.durations.length < MAX_DURATION_SAMPLES) bucket.durations.push(sample.durationMs);
    }
    if (typeof sample.subjectId === 'string' && sample.subjectId.length > 0) {
      let set = contributorsByDay.get(day);
      if (!set) {
        set = new Set();
        contributorsByDay.set(day, set);
      }
      if (set.size < MAX_CONTRIBUTOR_IDS) set.add(crypto.createHash('sha256').update(sample.subjectId).digest('hex'));
    }
  } catch {
    // best-effort
  }
}

/** 95th percentile (nearest-rank) over the window's latency samples. */
function percentile95(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = values.slice().sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1);
  return sorted[idx];
}

/** Aggregate contribution outcomes over the last `windowDays` days (default 30). */
export function getContentIntelContributionSnapshot(windowDays: number = 30): ContributionTelemetrySnapshot {
  ensureLoaded();
  const clamped = Math.max(1, Math.min(windowDays, MAX_WINDOW_DAYS));
  const now = Date.now();
  persistDay(dayKey(now));

  let total = 0;
  let applied = 0;
  let rejectedDowngrade = 0;
  let rejectedRevoked = 0;
  let rejectedVerified = 0;
  let rejectedInvalid = 0;
  let disabled = 0;
  let duplicate = 0;
  let pendingCorroboration = 0;
  let uniqueEvidence = 0;
  let corroborated = 0;
  let withSignals = 0;
  let withIdentity = 0;
  let totalDurationMs = 0;
  let durationSamples = 0;
  const durations: number[] = [];
  for (const [day, bucket] of memoryBuckets) {
    if (!isWithinWindow(day, now, clamped)) continue;
    total += bucket.total;
    applied += bucket.applied;
    rejectedDowngrade += bucket.rejectedDowngrade;
    rejectedRevoked += bucket.rejectedRevoked;
    rejectedVerified += bucket.rejectedVerified;
    rejectedInvalid += bucket.rejectedInvalid;
    disabled += bucket.disabled;
    duplicate += bucket.duplicate;
    pendingCorroboration += bucket.pendingCorroboration;
    uniqueEvidence += bucket.uniqueEvidence;
    corroborated += bucket.corroborated;
    withSignals += bucket.withSignals;
    withIdentity += bucket.withIdentity;
    totalDurationMs += bucket.totalDurationMs;
    durationSamples += bucket.durationSamples;
    durations.push(...bucket.durations);
  }

  const seenContributors = new Set<string>();
  for (const [day, set] of contributorsByDay) {
    if (!isWithinWindow(day, now, clamped)) continue;
    for (const hash of set) seenContributors.add(hash);
  }

  const dailySeries: ContributionDailyPoint[] = [];
  for (let d = 0; d < clamped; d++) {
    const day = dayKey(now - (clamped - 1 - d) * DAY_MS);
    const bucket = memoryBuckets.get(day);
    dailySeries.push({
      day,
      total: bucket?.total ?? 0,
      applied: bucket?.applied ?? 0,
      rejectedDowngrade: bucket?.rejectedDowngrade ?? 0,
      rejectedRevoked: bucket?.rejectedRevoked ?? 0,
      rejectedVerified: bucket?.rejectedVerified ?? 0,
      rejectedInvalid: bucket?.rejectedInvalid ?? 0,
      disabled: bucket?.disabled ?? 0,
      duplicate: bucket?.duplicate ?? 0,
      pendingCorroboration: bucket?.pendingCorroboration ?? 0,
      uniqueEvidence: bucket?.uniqueEvidence ?? 0,
      corroborated: bucket?.corroborated ?? 0,
      withSignals: bucket?.withSignals ?? 0,
      withIdentity: bucket?.withIdentity ?? 0,
    });
  }

  return {
    windowDays: clamped,
    total,
    applied,
    rejectedDowngrade,
    rejectedRevoked,
    rejectedVerified,
    rejectedInvalid,
    disabled,
    duplicate,
    pendingCorroboration,
    uniqueEvidence,
    corroborated,
    withSignals,
    withIdentity,
    avgDurationMs: durationSamples === 0 ? 0 : totalDurationMs / durationSamples,
    p95DurationMs: percentile95(durations),
    dailySeries,
    distinctContributors: seenContributors.size,
  };
}
