import { getDb } from '@/lib/local-db';

export interface RemoteScanTelemetrySample {
  success: boolean;
  durationMs: number;
  /** Engine-level failure (rejected scan). */
  rejected?: boolean;
  quotaBlocked?: boolean;
  rateLimited?: boolean;
  /** Queue-level rejection (busy or job timeout). */
  busyRejected?: boolean;
  findingsCount?: number;
}

export interface RemoteScanDailyPoint {
  day: string;
  total: number;
  success: number;
  failed: number;
  quotaBlocked: number;
  busyRejected: number;
  rateLimited: number;
  findingsTotal: number;
}

export interface RemoteScanSnapshot {
  windowDays: number;
  total: number;
  success: number;
  failed: number;
  quotaBlocked: number;
  busyRejected: number;
  rateLimited: number;
  avgDurationMs: number;
  p95DurationMs: number;
  dailySeries: RemoteScanDailyPoint[];
  findingsTotal: number;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_WINDOW_DAYS = 90;
const MAX_DURATION_SAMPLES = 4096;

interface DayBucket {
  total: number;
  success: number;
  failed: number;
  quotaBlocked: number;
  busyRejected: number;
  rateLimited: number;
  totalDurationMs: number;
  durationSamples: number;
  /** Capped per-day duration sample array (aggregated, never manifests). */
  durations: number[];
  findingsTotal: number;
}

function emptyBucket(): DayBucket {
  return {
    total: 0,
    success: 0,
    failed: 0,
    quotaBlocked: 0,
    busyRejected: 0,
    rateLimited: 0,
    totalDurationMs: 0,
    durationSamples: 0,
    durations: [],
    findingsTotal: 0,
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
      .prepare('SELECT day, stats_json FROM remote_scan_stats')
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
    // best-effort — telemetry must never break a scan
  }
}

function persistDay(day: string): void {
  const bucket = memoryBuckets.get(day);
  if (!bucket) return;
  try {
    getDb().prepare('INSERT OR REPLACE INTO remote_scan_stats (day, stats_json) VALUES (?, ?)').run(day, JSON.stringify(bucket));
  } catch {
    // best-effort
  }
}

/** Reset memory + persisted remote-scan buckets (tests / admin reset). */
export function clearRemoteScanTelemetry(): void {
  memoryBuckets.clear();
  loaded = true;
  try {
    getDb().prepare('DELETE FROM remote_scan_stats').run();
  } catch {
    // best-effort
  }
}

/**
 * Record a remote-scan outcome. Best-effort: never throws, even when the db is
 * closed or rejects. `at` is overridable for deterministic window tests.
 */
export function recordRemoteScanTelemetry(sample: RemoteScanTelemetrySample, at: number = Date.now()): void {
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
    if (sample.success) bucket.success += 1;
    else bucket.failed += 1;
    if (sample.quotaBlocked) bucket.quotaBlocked += 1;
    if (sample.rateLimited) bucket.rateLimited += 1;
    if (sample.busyRejected || sample.rejected) bucket.busyRejected += 1;
    if (typeof sample.durationMs === 'number' && Number.isFinite(sample.durationMs)) {
      bucket.totalDurationMs += sample.durationMs;
      bucket.durationSamples += 1;
      if (bucket.durations.length < MAX_DURATION_SAMPLES) bucket.durations.push(sample.durationMs);
    }
    if (typeof sample.findingsCount === 'number' && Number.isFinite(sample.findingsCount)) {
      bucket.findingsTotal += sample.findingsCount;
    }
  } catch {
    // best-effort
  }
}

/** 95th percentile (nearest-rank) over the window's duration samples. */
function percentile95(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = values.slice().sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1);
  return sorted[idx];
}

/** Aggregate remote-scan outcomes over the last `windowDays` days (default 30). */
export function getRemoteScanSnapshot(windowDays: number = 30): RemoteScanSnapshot {
  ensureLoaded();
  const clamped = Math.max(1, Math.min(windowDays, MAX_WINDOW_DAYS));
  const now = Date.now();
  persistDay(dayKey(now));

  let total = 0;
  let success = 0;
  let failed = 0;
  let quotaBlocked = 0;
  let busyRejected = 0;
  let rateLimited = 0;
  let findingsTotal = 0;
  let totalDurationMs = 0;
  let durationSamples = 0;
  const durations: number[] = [];
  for (const [day, bucket] of memoryBuckets) {
    if (!isWithinWindow(day, now, clamped)) continue;
    total += bucket.total;
    success += bucket.success;
    failed += bucket.failed;
    quotaBlocked += bucket.quotaBlocked;
    busyRejected += bucket.busyRejected;
    rateLimited += bucket.rateLimited;
    findingsTotal += bucket.findingsTotal;
    totalDurationMs += bucket.totalDurationMs;
    durationSamples += bucket.durationSamples;
    durations.push(...bucket.durations);
  }

  const dailySeries: RemoteScanDailyPoint[] = [];
  for (let d = 0; d < clamped; d++) {
    const day = dayKey(now - (clamped - 1 - d) * DAY_MS);
    const bucket = memoryBuckets.get(day);
    dailySeries.push({
      day,
      total: bucket?.total ?? 0,
      success: bucket?.success ?? 0,
      failed: bucket?.failed ?? 0,
      quotaBlocked: bucket?.quotaBlocked ?? 0,
      busyRejected: bucket?.busyRejected ?? 0,
      rateLimited: bucket?.rateLimited ?? 0,
      findingsTotal: bucket?.findingsTotal ?? 0,
    });
  }

  return {
    windowDays: clamped,
    total,
    success,
    failed,
    quotaBlocked,
    busyRejected,
    rateLimited,
    avgDurationMs: durationSamples === 0 ? 0 : totalDurationMs / durationSamples,
    p95DurationMs: percentile95(durations),
    dailySeries,
    findingsTotal,
  };
}
