/**
 * Sentinel: Content-intel lookup telemetry (Cloud Intelligence API)
 *
 * Daily buckets (last 90 days) of aggregated outcomes for the read-only
 * intelligence lookup: queries, hits (found), usable hits, miss reasons, and a
 * latency distribution. Only AGGREGATED counters plus a per-day latency sample
 * array (capped, no content ids) are stored — never content identities — so
 * this data is safe to expose on the internal admin stats endpoint.
 */

import { getDb } from '@/lib/local-db';
import type { MatchState } from './content_intel_match';

export type LookupMissReason = 'invalid' | 'revoked' | 'not_decisive' | 'scanner_mismatch' | 'ttl_expired';

export interface LookupTelemetrySample {
  found: boolean;
  usable: boolean;
  reason?: string;
  latencyMs: number;
}

/** N3.3 match outcome counters (shared table, additive — no new schema). */
export interface MatchTelemetrySample {
  state: MatchState;
  usable: boolean;
  newBehavior: boolean;
  artifactMismatch: boolean;
  latencyMs: number;
}

/** One chartable point per day in the window (zero-filled). */
export interface LookupDailyPoint {
  day: string;
  queries: number;
  hits: number;
  usable: number;
  hitRatio: number;
}

export interface LookupTelemetrySnapshot {
  windowDays: number;
  queries: number;
  hits: number;
  usableHits: number;
  hitRate: number;
  usableRate: number;
  missesByReason: Record<LookupMissReason, number>;
  avgLatencyMs: number;
  p95LatencyMs: number;
  dailySeries: LookupDailyPoint[];
  /** N3.3 match counters (additive). */
  matches: number;
  matchesByState: Record<MatchState, number>;
  newBehaviorMatches: number;
  artifactMismatchMatches: number;
  usableMatches: number;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_WINDOW_DAYS = 90;
const MAX_LATENCY_SAMPLES = 4096;

const ALL_REASONS: LookupMissReason[] = ['invalid', 'revoked', 'not_decisive', 'scanner_mismatch', 'ttl_expired'];
const ALL_MATCH_STATES: MatchState[] = ['NO_MATCH', 'OBSERVED', 'CORROBORATED', 'MALICIOUS'];

interface DayBucket {
  queries: number;
  hits: number;
  usable: number;
  missesByReason: Record<LookupMissReason, number>;
  totalLatencyMs: number;
  latencySamples: number;
  /** Capped per-day latency sample array (aggregated, never per-contentId). */
  latencies: number[];
  matches: number;
  matchesByState: Record<MatchState, number>;
  newBehaviorMatches: number;
  artifactMismatchMatches: number;
  usableMatches: number;
}

function emptyMisses(): Record<LookupMissReason, number> {
  return { invalid: 0, revoked: 0, not_decisive: 0, scanner_mismatch: 0, ttl_expired: 0 };
}

function emptyMatchStates(): Record<MatchState, number> {
  return { NO_MATCH: 0, OBSERVED: 0, CORROBORATED: 0, MALICIOUS: 0 };
}

function emptyBucket(): DayBucket {
  return {
    queries: 0,
    hits: 0,
    usable: 0,
    missesByReason: emptyMisses(),
    totalLatencyMs: 0,
    latencySamples: 0,
    latencies: [],
    matches: 0,
    matchesByState: emptyMatchStates(),
    newBehaviorMatches: 0,
    artifactMismatchMatches: 0,
    usableMatches: 0,
  };
}

const memoryBuckets = new Map<string, DayBucket>();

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
      .prepare('SELECT day, stats_json FROM intel_lookup_stats')
      .all() as Array<{ day: string; stats_json: string }>;
    const now = Date.now();
    for (const row of rows) {
      if (memoryBuckets.has(row.day) || !isWithinWindow(row.day, now, MAX_WINDOW_DAYS)) continue;
      try {
        const parsed = JSON.parse(row.stats_json) as Partial<DayBucket>;
        if (parsed && typeof parsed.queries === 'number') {
          memoryBuckets.set(row.day, {
            ...emptyBucket(),
            ...parsed,
            missesByReason: { ...emptyMisses(), ...(parsed.missesByReason ?? {}) },
            matchesByState: { ...emptyMatchStates(), ...(parsed.matchesByState ?? {}) },
            latencies: Array.isArray(parsed.latencies) ? parsed.latencies.slice(0, MAX_LATENCY_SAMPLES) : [],
          });
        }
      } catch {
        // skip corrupt row
      }
    }
  } catch {
    // best-effort — telemetry must never break a lookup
  }
}

function persistDay(day: string): void {
  const bucket = memoryBuckets.get(day);
  if (!bucket) return;
  try {
    getDb().prepare('INSERT OR REPLACE INTO intel_lookup_stats (day, stats_json) VALUES (?, ?)').run(day, JSON.stringify(bucket));
  } catch {
    // best-effort
  }
}

/** Reset memory + persisted lookup buckets (tests / admin reset). */
export function clearContentIntelLookupTelemetry(): void {
  memoryBuckets.clear();
  loaded = true;
  try {
    getDb().prepare('DELETE FROM intel_lookup_stats').run();
  } catch {
    // best-effort
  }
}

/**
 * Record a lookup outcome. Best-effort: never throws, even when the db is
 * closed or rejects. `at` is overridable for deterministic window tests.
 */
export function recordLookupTelemetry(sample: LookupTelemetrySample, at: number = Date.now()): void {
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
    bucket.queries += 1;
    if (sample.found) bucket.hits += 1;
    if (sample.usable) bucket.usable += 1;
    if (sample.reason && (ALL_REASONS as string[]).includes(sample.reason)) {
      bucket.missesByReason[sample.reason as LookupMissReason] += 1;
    }
    if (typeof sample.latencyMs === 'number' && Number.isFinite(sample.latencyMs)) {
      bucket.totalLatencyMs += sample.latencyMs;
      bucket.latencySamples += 1;
      if (bucket.latencies.length < MAX_LATENCY_SAMPLES) bucket.latencies.push(sample.latencyMs);
    }
  } catch {
    // best-effort
  }
}

/**
 * Record a match outcome (N3.3) into the same daily buckets as lookups.
 * Best-effort: never throws. `at` is overridable for deterministic window tests.
 */
export function recordMatchTelemetry(sample: MatchTelemetrySample, at: number = Date.now()): void {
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
    bucket.matches += 1;
    if ((ALL_MATCH_STATES as string[]).includes(sample.state)) {
      bucket.matchesByState[sample.state] += 1;
    }
    if (sample.usable) bucket.usableMatches += 1;
    if (sample.newBehavior) bucket.newBehaviorMatches += 1;
    if (sample.artifactMismatch) bucket.artifactMismatchMatches += 1;
    if (typeof sample.latencyMs === 'number' && Number.isFinite(sample.latencyMs)) {
      bucket.totalLatencyMs += sample.latencyMs;
      bucket.latencySamples += 1;
      if (bucket.latencies.length < MAX_LATENCY_SAMPLES) bucket.latencies.push(sample.latencyMs);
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

/** Aggregate lookup outcomes over the last `windowDays` days (default 30). */
export function getContentIntelLookupSnapshot(windowDays: number = 30): LookupTelemetrySnapshot {
  ensureLoaded();
  const clamped = Math.max(1, Math.min(windowDays, MAX_WINDOW_DAYS));
  const now = Date.now();
  persistDay(dayKey(now));

  let queries = 0;
  let hits = 0;
  let usable = 0;
  let totalLatencyMs = 0;
  let latencySamples = 0;
  let matches = 0;
  let newBehaviorMatches = 0;
  let artifactMismatchMatches = 0;
  let usableMatches = 0;
  const misses = emptyMisses();
  const matchesByState = emptyMatchStates();
  const latencies: number[] = [];
  for (const [day, bucket] of memoryBuckets) {
    if (!isWithinWindow(day, now, clamped)) continue;
    queries += bucket.queries;
    hits += bucket.hits;
    usable += bucket.usable;
    totalLatencyMs += bucket.totalLatencyMs;
    latencySamples += bucket.latencySamples;
    for (const reason of ALL_REASONS) misses[reason] += bucket.missesByReason[reason];
    latencies.push(...bucket.latencies);
    matches += bucket.matches;
    for (const state of ALL_MATCH_STATES) matchesByState[state] += bucket.matchesByState[state];
    newBehaviorMatches += bucket.newBehaviorMatches;
    artifactMismatchMatches += bucket.artifactMismatchMatches;
    usableMatches += bucket.usableMatches;
  }

  const dailySeries: LookupDailyPoint[] = [];
  for (let d = 0; d < clamped; d++) {
    const day = dayKey(now - (clamped - 1 - d) * DAY_MS);
    const bucket = memoryBuckets.get(day);
    const dayQueries = bucket?.queries ?? 0;
    const dayHits = bucket?.hits ?? 0;
    const dayUsable = bucket?.usable ?? 0;
    dailySeries.push({
      day,
      queries: dayQueries,
      hits: dayHits,
      usable: dayUsable,
      hitRatio: dayQueries === 0 ? 0 : dayHits / dayQueries,
    });
  }

  return {
    windowDays: clamped,
    queries,
    hits,
    usableHits: usable,
    hitRate: queries === 0 ? 0 : hits / queries,
    usableRate: queries === 0 ? 0 : usable / queries,
    missesByReason: misses,
    avgLatencyMs: latencySamples === 0 ? 0 : totalLatencyMs / latencySamples,
    p95LatencyMs: percentile95(latencies),
    dailySeries,
    matches,
    matchesByState,
    newBehaviorMatches,
    artifactMismatchMatches,
    usableMatches,
  };
}
