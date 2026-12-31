/**
 * Sentinel: Content-Intel telemetry (Fase 2.8)
 *
 * Daily counter buckets (last 90 days) with best-effort SQLite persistence, so
 * an internal dashboard can answer "last 30 days" questions from a running
 * instance. Only AGGREGATED counters are stored — never content ids, manifests,
 * or repo keys — so this data is safe to expose internally.
 *
 * Economics are documented ESTIMATES:
 *  - `bytesSaved` uses the registry's `dist.unpackedSize` as a proxy for tarball
 *    content that a replay hit avoids re-fetching/re-analyzing.
 *  - `downloadTimeSavedMs` / `analysisTimeSavedMs` attribute the rolling average
 *    of MEASURED fetch/analysis durations (from the miss path) to every hit.
 *  - `estimatedCostSavedUsd` multiplies those by tunable bandwidth/compute rates
 *    (`SENTINEL_CONTENT_INTEL_COST_PER_GB`, `SENTINEL_CONTENT_INTEL_COST_PER_CORE_HOUR`).
 */

import { getDb } from '@/lib/local-db';
import type { ContentIntelVerdict } from './content_intel';

export type ContentIntelTelemetryEvent =
  | 'cache_hit'
  | 'cache_miss'
  | 'reputation_hit'
  | 'download_skipped'
  | 'new_content'
  | 'revalidation'
  | 'scanner_upgrade'
  | 'ttl_expiry'
  | 'revocation'
  | 'cache_false_hit'
  | 'cache_expired'
  | 'cache_revoked'
  | 'cache_scanner_upgrade';

export interface ContentIntelTelemetrySample {
  /** Proxy for tarball bytes the replay avoided (registry `dist.unpackedSize`). */
  bytesSaved?: number;
  /** Measured registry-document fetch duration (miss path). */
  downloadMs?: number;
  /** Measured manifest-analysis duration (miss path). */
  analysisMs?: number;
  /** Verdict state served by a `cache_hit` (for hit-state distribution). */
  verdict?: ContentIntelVerdict;
}

export interface ContentIntelTelemetryQuality {
  knownRecords: number;
  historyLengthAvg: number;
  averageRevalidations: number;
  averageAgeMs: number;
  confidenceGrowthAvg: number;
}

/** Why a cached record was found but could not be served as a hit. */
export interface ContentIntelMissReasons {
  /** Row existed but failed signature verification (tamper/corruption). */
  cacheFalseHit: number;
  /** Record older than the TTL. */
  cacheExpired: number;
  /** Record in REVOKED state. */
  cacheRevoked: number;
  /** Record produced by a different scanner version. */
  cacheScannerUpgrade: number;
}

export interface ContentIntelStateShare {
  count: number;
  /** Percentage of served hits that had this verdict (0–100, one decimal). */
  pct: number;
}

export interface ContentIntelStateDistribution {
  knownSafe: ContentIntelStateShare;
  suspicious: ContentIntelStateShare;
  malicious: ContentIntelStateShare;
}

/** One chartable point per day in the window (zero-filled). */
export interface ContentIntelDailyPoint {
  day: string;
  cacheHits: number;
  cacheMisses: number;
  reputationHits: number;
  cacheHitRatio: number;
  bytesSaved: number;
  downloadsSkipped: number;
  newContentIds: number;
  revalidations: number;
}

export interface ContentIntelTelemetrySnapshot {
  windowDays: number;
  cacheHits: number;
  cacheMisses: number;
  reputationHits: number;
  /** (cacheHits + reputationHits) / (cacheHits + reputationHits + cacheMisses). */
  cacheHitRatio: number;
  downloadsSkipped: number;
  bytesSaved: number;
  downloadTimeSavedMs: number;
  analysisTimeSavedMs: number;
  newContentIds: number;
  knownContentIds: number;
  /** newContentIds / knownContentIds — how much of the knowledge base was added in the window. */
  knowledgeGrowthRate: number;
  /** Documented ESTIMATE in USD of the bandwidth + compute the cache avoided. */
  estimatedCostSavedUsd: number;
  revalidations: number;
  scannerUpgrades: number;
  ttlExpiries: number;
  revocations: number;
  missReasons: ContentIntelMissReasons;
  stateDistribution: ContentIntelStateDistribution;
  dailySeries: ContentIntelDailyPoint[];
  quality: ContentIntelTelemetryQuality;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_WINDOW_DAYS = 90;
const QUALITY_SAMPLE_LIMIT = 1000;
const COMPUTE_CORES = 1;

interface DayBucket {
  events: Record<ContentIntelTelemetryEvent, number>;
  bytesSaved: number;
  downloadMs: number;
  analysisMs: number;
  hitKnownSafe: number;
  hitSuspicious: number;
  hitMalicious: number;
}

const ALL_EVENTS: ContentIntelTelemetryEvent[] = [
  'cache_hit',
  'cache_miss',
  'reputation_hit',
  'download_skipped',
  'new_content',
  'revalidation',
  'scanner_upgrade',
  'ttl_expiry',
  'revocation',
  'cache_false_hit',
  'cache_expired',
  'cache_revoked',
  'cache_scanner_upgrade',
];

function emptyBucket(): DayBucket {
  const events = {} as Record<ContentIntelTelemetryEvent, number>;
  for (const event of ALL_EVENTS) events[event] = 0;
  return { events, bytesSaved: 0, downloadMs: 0, analysisMs: 0, hitKnownSafe: 0, hitSuspicious: 0, hitMalicious: 0 };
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
    const rows = getDb().prepare('SELECT day, stats_json FROM content_intel_stats').all() as Array<{ day: string; stats_json: string }>;
    const now = Date.now();
    for (const row of rows) {
      if (memoryBuckets.has(row.day) || !isWithinWindow(row.day, now, MAX_WINDOW_DAYS)) continue;
      try {
        const parsed = JSON.parse(row.stats_json) as Partial<DayBucket>;
        if (parsed && parsed.events && typeof parsed.events.cache_hit === 'number') {
          memoryBuckets.set(row.day, {
            ...emptyBucket(),
            ...parsed,
            events: { ...emptyBucket().events, ...parsed.events },
          });
        }
      } catch {
        // skip corrupt row
      }
    }
  } catch {
    // best-effort — telemetry must never break a scan
  }
}

function persistDay(day: string): void {
  const bucket = memoryBuckets.get(day);
  if (!bucket) return;
  try {
    getDb().prepare('INSERT OR REPLACE INTO content_intel_stats (day, stats_json) VALUES (?, ?)').run(day, JSON.stringify(bucket));
  } catch {
    // best-effort
  }
}

/** Reset memory + persisted buckets and rolling averages (tests / admin reset). */
export function clearContentIntelTelemetry(): void {
  memoryBuckets.clear();
  loaded = true;
  fetchDurationAvgMs = 0;
  fetchDurationN = 0;
  analysisDurationAvgMs = 0;
  analysisDurationN = 0;
  try {
    getDb().prepare('DELETE FROM content_intel_stats').run();
  } catch {
    // best-effort
  }
}

/** Record a telemetry event. `at` is overridable for deterministic window tests. */
export function emit(event: ContentIntelTelemetryEvent, sample?: ContentIntelTelemetrySample, at: number = Date.now()): void {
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
  bucket.events[event] += 1;
  if (sample) {
    if (sample.bytesSaved) bucket.bytesSaved += sample.bytesSaved;
    if (sample.downloadMs) bucket.downloadMs += sample.downloadMs;
    if (sample.analysisMs) bucket.analysisMs += sample.analysisMs;
    if (sample.verdict === 'KNOWN_SAFE') bucket.hitKnownSafe += 1;
    else if (sample.verdict === 'SUSPICIOUS') bucket.hitSuspicious += 1;
    else if (sample.verdict === 'MALICIOUS') bucket.hitMalicious += 1;
  }
}

// Rolling averages of MEASURED durations, used to estimate what a hit saved.
let fetchDurationAvgMs = 0;
let fetchDurationN = 0;
let analysisDurationAvgMs = 0;
let analysisDurationN = 0;

/** Feed a measured registry-document fetch duration (miss path). */
export function observeFetchDuration(ms: number): void {
  fetchDurationAvgMs = fetchDurationN === 0 ? ms : (fetchDurationAvgMs * fetchDurationN + ms) / (fetchDurationN + 1);
  fetchDurationN += 1;
}

/** Feed a measured manifest-analysis duration (miss path). */
export function observeAnalysisDuration(ms: number): void {
  analysisDurationAvgMs = analysisDurationN === 0 ? ms : (analysisDurationAvgMs * analysisDurationN + ms) / (analysisDurationN + 1);
  analysisDurationN += 1;
}

/** USD-per-GB and USD-per-core-hour rates for the `estimatedCostSavedUsd` estimate. */
function costConstants(): { perGb: number; perCoreHour: number } {
  return {
    perGb: parseFloat(process.env.SENTINEL_CONTENT_INTEL_COST_PER_GB ?? '0.09'),
    perCoreHour: parseFloat(process.env.SENTINEL_CONTENT_INTEL_COST_PER_CORE_HOUR ?? '0.06'),
  };
}

function countKnownContentIds(): number {
  try {
    const row = getDb().prepare('SELECT COUNT(*) AS n FROM content_intel').get() as { n: number } | undefined;
    return row?.n ?? 0;
  } catch {
    return 0;
  }
}

interface ContentIntelRecordLike {
  firstSeen?: number;
  evidenceHistory?: unknown[];
  revalidationHistory?: Array<{ trigger?: string }>;
  confidenceHistory?: Array<{ confidence?: number }>;
}

function sampleQuality(): ContentIntelTelemetryQuality {
  let historySum = 0;
  let revalidationSum = 0;
  let ageSum = 0;
  let confidenceGrowthSum = 0;
  let withHistory = 0;
  let knownRecords = 0;
  try {
    const countRow = getDb().prepare('SELECT COUNT(*) AS n FROM content_intel').get() as { n: number } | undefined;
    knownRecords = countRow?.n ?? 0;
    const rows = getDb()
      .prepare('SELECT record_json FROM content_intel ORDER BY updated_at DESC LIMIT ?')
      .all(QUALITY_SAMPLE_LIMIT) as Array<{ record_json: string }>;
    const now = Date.now();
    for (const row of rows) {
      try {
        const rec = JSON.parse(row.record_json) as ContentIntelRecordLike;
        const history = rec.evidenceHistory ?? [];
        const revalidations = (rec.revalidationHistory ?? []).filter((e) => e.trigger && e.trigger !== 'first_analysis').length;
        const confidence = rec.confidenceHistory ?? [];
        historySum += history.length;
        revalidationSum += revalidations;
        if (rec.firstSeen) ageSum += now - rec.firstSeen;
        if (confidence.length >= 2) {
          const first = confidence[0].confidence ?? 0;
          const last = confidence[confidence.length - 1].confidence ?? 0;
          confidenceGrowthSum += last - first;
        }
        withHistory += 1;
      } catch {
        // skip corrupt row
      }
    }
  } catch {
    // best-effort
  }
  const n = withHistory;
  return {
    knownRecords,
    historyLengthAvg: n === 0 ? 0 : historySum / n,
    averageRevalidations: n === 0 ? 0 : revalidationSum / n,
    averageAgeMs: n === 0 ? 0 : ageSum / n,
    confidenceGrowthAvg: n === 0 ? 0 : confidenceGrowthSum / n,
  };
}

/** Aggregate the last `windowDays` days (default 30) of telemetry. */
export function getContentIntelTelemetrySnapshot(windowDays: number = 30): ContentIntelTelemetrySnapshot {
  ensureLoaded();
  const clamped = Math.max(1, Math.min(windowDays, MAX_WINDOW_DAYS));
  const now = Date.now();
  persistDay(dayKey(now));

  let cacheHits = 0;
  let cacheMisses = 0;
  let reputationHits = 0;
  let downloadsSkipped = 0;
  let bytesSaved = 0;
  let newContent = 0;
  let revalidations = 0;
  let scannerUpgrades = 0;
  let ttlExpiries = 0;
  let revocations = 0;
  let falseHits = 0;
  let expired = 0;
  let revokedHits = 0;
  let scannerUpgradeHits = 0;
  let hitKnownSafe = 0;
  let hitSuspicious = 0;
  let hitMalicious = 0;
  for (const [day, bucket] of memoryBuckets) {
    if (!isWithinWindow(day, now, clamped)) continue;
    cacheHits += bucket.events.cache_hit;
    cacheMisses += bucket.events.cache_miss;
    reputationHits += bucket.events.reputation_hit;
    downloadsSkipped += bucket.events.download_skipped;
    bytesSaved += bucket.bytesSaved;
    newContent += bucket.events.new_content;
    revalidations += bucket.events.revalidation;
    scannerUpgrades += bucket.events.scanner_upgrade;
    ttlExpiries += bucket.events.ttl_expiry;
    revocations += bucket.events.revocation;
    falseHits += bucket.events.cache_false_hit;
    expired += bucket.events.cache_expired;
    revokedHits += bucket.events.cache_revoked;
    scannerUpgradeHits += bucket.events.cache_scanner_upgrade;
    hitKnownSafe += bucket.hitKnownSafe;
    hitSuspicious += bucket.hitSuspicious;
    hitMalicious += bucket.hitMalicious;
  }
  const totalCache = cacheHits + reputationHits + cacheMisses;
  const knownContentIds = countKnownContentIds();
  const hitStatesTotal = hitKnownSafe + hitSuspicious + hitMalicious;
  const stateShare = (n: number): ContentIntelStateShare =>
    hitStatesTotal === 0 ? { count: n, pct: 0 } : { count: n, pct: Math.round((n / hitStatesTotal) * 1000) / 10 };

  const dailySeries: ContentIntelDailyPoint[] = [];
  for (let d = 0; d < clamped; d++) {
    const day = dayKey(now - (clamped - 1 - d) * DAY_MS);
    const bucket = memoryBuckets.get(day);
    const dayHits = bucket?.events.cache_hit ?? 0;
    const dayMisses = bucket?.events.cache_miss ?? 0;
    const dayReputation = bucket?.events.reputation_hit ?? 0;
    const dayTotal = dayHits + dayReputation + dayMisses;
    dailySeries.push({
      day,
      cacheHits: dayHits,
      cacheMisses: dayMisses,
      reputationHits: dayReputation,
      cacheHitRatio: dayTotal === 0 ? 0 : (dayHits + dayReputation) / dayTotal,
      bytesSaved: bucket?.bytesSaved ?? 0,
      downloadsSkipped: bucket?.events.download_skipped ?? 0,
      newContentIds: bucket?.events.new_content ?? 0,
      revalidations: bucket?.events.revalidation ?? 0,
    });
  }

  const cost = costConstants();
  const estimatedCostSavedUsd =
    (bytesSaved / 1024 ** 3) * cost.perGb +
    ((reputationHits * fetchDurationAvgMs + cacheHits * analysisDurationAvgMs) / 3_600_000) * COMPUTE_CORES * cost.perCoreHour;

  return {
    windowDays: clamped,
    cacheHits,
    cacheMisses,
    reputationHits,
    cacheHitRatio: totalCache === 0 ? 0 : (cacheHits + reputationHits) / totalCache,
    downloadsSkipped,
    bytesSaved,
    downloadTimeSavedMs: Math.round(reputationHits * fetchDurationAvgMs),
    analysisTimeSavedMs: Math.round(cacheHits * analysisDurationAvgMs),
    newContentIds: newContent,
    knownContentIds,
    knowledgeGrowthRate: knownContentIds === 0 ? 0 : newContent / knownContentIds,
    estimatedCostSavedUsd: Math.round(estimatedCostSavedUsd * 1e4) / 1e4,
    revalidations,
    scannerUpgrades,
    ttlExpiries,
    revocations,
    missReasons: { cacheFalseHit: falseHits, cacheExpired: expired, cacheRevoked: revokedHits, cacheScannerUpgrade: scannerUpgradeHits },
    stateDistribution: { knownSafe: stateShare(hitKnownSafe), suspicious: stateShare(hitSuspicious), malicious: stateShare(hitMalicious) },
    dailySeries,
    quality: sampleQuality(),
  };
}
