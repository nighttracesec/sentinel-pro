/**
 * Sentinel: Content-intel dashboard aggregation (read-only, admin)
 *
 * Pure, deterministic views over the existing collective-intelligence data:
 * the evidence pool (`content_intel_evidence`), the canonical records
 * (`content_intel`), and the contribution telemetry. Every compute function is
 * pure (data in → data out) so the dashboard is unit-testable against synthetic
 * datasets; the `getIntelligenceDashboard` facade is the only place that reads
 * the store.
 *
 * Privacy: this module never persists anything. It exposes aggregated metrics
 * only — no manifests, no contributor ids (contributors are already sha256 in
 * the pool, and only distinct counts are surfaced), no per-content evidence
 * details.
 *
 * Honesty constraints (N3.1/N3.2):
 *   - The pool records `first_seen_at` per observation but NO per-observation
 *     last-seen. The dependency rollup therefore reports `mostRecentAt` (the
 *     newest observation ARRIVAL for the package), documented as such — it is
 *     never labeled "last seen".
 *   - Time-to-corroboration is computed ONLY from the persisted canonical
 *     corroboration event: `revalidationHistory` with `trigger: 'corroborated'`
 *     and its real `at` timestamp minus the record's `firstSeen`. If no such
 *     event exists (never corroborated, or the event was evicted from the
 *     capped history), the view is `available: false` with a reason — a
 *     timestamp is never invented. History is capped at MAX_HISTORY_ENTRIES, so
 *     this covers content corroborated within the retained history window.
 */

import { getDb } from '@/lib/local-db';
import { canonicalSignals } from './signals';
import type { ContentIntelRecord, RiskBand } from './content_intel';
import {
  getAllEvidenceObservations,
  type EvidenceObservation,
} from './content_intel_evidence';
import {
  getContentIntelContributionSnapshot,
  type ContributionTelemetrySnapshot,
} from './content_intel_contribution_telemetry';

export const MAX_DASHBOARD_WINDOW_DAYS = 90;

const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;

const RISK_RANK: Record<RiskBand, number> = { low: 0, medium: 1, high: 2, critical: 3 };
const RISK_BANDS: RiskBand[] = ['low', 'medium', 'high', 'critical'];

function dayKey(at: number): string {
  return new Date(at).toISOString().slice(0, 10);
}

function clampWindow(windowDays: number): number {
  return Math.max(1, Math.min(windowDays, MAX_DASHBOARD_WINDOW_DAYS));
}

/** The `windowDays` UTC day strings ending today (chronological). */
function buildWindowDays(windowDays: number, now: number): string[] {
  const days: string[] = [];
  for (let d = clampWindow(windowDays) - 1; d >= 0; d--) {
    days.push(dayKey(now - d * DAY_MS));
  }
  return days;
}

// ─── 1. Knowledge growth ─────────────────────────────────────────────────────

export interface KnowledgeGrowthDayPoint {
  day: string;
  /** New unique observations in the pool whose first-seen fell on this day. */
  newEvidence: number;
  /** Distinct content ids first seen this day. */
  newArtifacts: number;
  /** Distinct package identities first seen this day. */
  newPackages: number;
  /** Canonical upgrades via corroboration (telemetry) on this day. */
  corroborated: number;
  /** Applied contributions (telemetry) on this day. */
  applied: number;
  /** Duplicate-to-total contribution ratio on this day (0 when none). */
  duplicateRate: number;
  totalContributions: number;
}

export interface KnowledgeGrowthTotals {
  evidence: number;
  artifacts: number;
  packages: number;
  corroborated: number;
  applied: number;
  contributors: number;
  duplicateRate: number;
}

export interface KnowledgeGrowth {
  windowDays: number;
  totals: KnowledgeGrowthTotals;
  dailySeries: KnowledgeGrowthDayPoint[];
}

export function computeKnowledgeGrowth(
  observations: EvidenceObservation[],
  telemetry: ContributionTelemetrySnapshot,
  windowDays: number,
  now: number = Date.now(),
): KnowledgeGrowth {
  const clamped = clampWindow(windowDays);
  const days = buildWindowDays(clamped, now);
  const daySet = new Set(days);

  const evidencePerDay = new Map<string, number>();
  const artifactFirst = new Map<string, number>();
  const packageFirst = new Map<string, number>();
  const contributors = new Set<string>();

  for (const o of observations) {
    const day = dayKey(o.firstSeenAt);
    if (!daySet.has(day)) continue;
    evidencePerDay.set(day, (evidencePerDay.get(day) ?? 0) + 1);
    contributors.add(o.contributorHash);
    // Order-independent: an artifact/package belongs to the day of its EARLIEST
    // in-window observation (min firstSeenAt), never "first seen in input".
    const aPrev = artifactFirst.get(o.contentId);
    if (aPrev === undefined || o.firstSeenAt < aPrev) artifactFirst.set(o.contentId, o.firstSeenAt);
    if (o.identity) {
      const pPrev = packageFirst.get(o.identity.packageIdentityHash);
      if (pPrev === undefined || o.firstSeenAt < pPrev) {
        packageFirst.set(o.identity.packageIdentityHash, o.firstSeenAt);
      }
    }
  }

  const telemetryByDay = new Map(telemetry.dailySeries.map((p) => [p.day, p]));

  const dailySeries: KnowledgeGrowthDayPoint[] = days.map((day) => {
    const point = telemetryByDay.get(day);
    const total = point?.total ?? 0;
    return {
      day,
      newEvidence: evidencePerDay.get(day) ?? 0,
      newArtifacts: [...artifactFirst.values()].filter((t) => dayKey(t) === day).length,
      newPackages: [...packageFirst.values()].filter((t) => dayKey(t) === day).length,
      corroborated: point?.corroborated ?? 0,
      applied: point?.applied ?? 0,
      duplicateRate: total > 0 ? (point?.duplicate ?? 0) / total : 0,
      totalContributions: total,
    };
  });

  const corroborated = telemetry.corroborated;
  const applied = telemetry.applied;

  return {
    windowDays: clamped,
    totals: {
      evidence: [...evidencePerDay.values()].reduce((a, b) => a + b, 0),
      artifacts: artifactFirst.size,
      packages: packageFirst.size,
      corroborated,
      applied,
      contributors: contributors.size,
      duplicateRate: telemetry.total > 0 ? telemetry.duplicate / telemetry.total : 0,
    },
    dailySeries,
  };
}

// ─── 2. Top signals ──────────────────────────────────────────────────────────

export interface SignalFrequency {
  signal: string;
  observations: number;
}

export interface SignalCoOccurrence {
  pair: string[];
  observations: number;
}

export interface TopSignals {
  totalObservations: number;
  observationsWithSignals: number;
  /** Frequency per signal across observations, desc. */
  frequency: SignalFrequency[];
  /** Sorted signal-pair co-occurrence within the same observation, desc. */
  coOccurrence: SignalCoOccurrence[];
}

export function computeTopSignals(observations: EvidenceObservation[]): TopSignals {
  const freq = new Map<string, number>();
  const pairs = new Map<string, number>();
  let withSignals = 0;

  for (const o of observations) {
    const signals = canonicalSignals(o.signals);
    if (signals.length === 0) continue;
    withSignals += 1;
    for (const s of signals) freq.set(s, (freq.get(s) ?? 0) + 1);
    for (let i = 0; i < signals.length; i++) {
      for (let j = i + 1; j < signals.length; j++) {
        const key = `${signals[i]}\u0000${signals[j]}`;
        pairs.set(key, (pairs.get(key) ?? 0) + 1);
      }
    }
  }

  const frequency = [...freq.entries()]
    .map(([signal, count]) => ({ signal, observations: count }))
    .sort((a, b) => b.observations - a.observations || a.signal.localeCompare(b.signal));
  const coOccurrence = [...pairs.entries()]
    .map(([key, count]) => ({ pair: key.split('\u0000'), observations: count }))
    .sort(
      (a, b) =>
        b.observations - a.observations ||
        a.pair[0].localeCompare(b.pair[0]) ||
        a.pair[1].localeCompare(b.pair[1]),
    );

  return { totalObservations: observations.length, observationsWithSignals: withSignals, frequency, coOccurrence };
}

// ─── 3. Dependency intelligence ──────────────────────────────────────────────

export interface DependencyRollup {
  packageIdentity: string;
  packageIdentityHash: string;
  ecosystem?: string;
  packageName?: string;
  packageVersion?: string;
  packageHash?: string;
  evidenceCount: number;
  distinctContributors: number;
  distinctArtifacts: number;
  firstSeenAt: number;
  /** Newest observation ARRIVAL for the package — the pool tracks no last-seen. */
  mostRecentAt: number;
  maxRisk: RiskBand;
  signals: SignalFrequency[];
  /** ≥2 distinct contributors reported the same state for this package. */
  corroborated: boolean;
}

export interface DependencyIntelligence {
  totalPackages: number;
  corroboratedPackages: number;
  packages: DependencyRollup[];
}

export function computeDependencyIntelligence(observations: EvidenceObservation[]): DependencyIntelligence {
  const groups = new Map<string, EvidenceObservation[]>();
  for (const o of observations) {
    if (!o.identity) continue;
    const list = groups.get(o.identity.packageIdentityHash);
    if (list) list.push(o);
    else groups.set(o.identity.packageIdentityHash, [o]);
  }

  const packages: DependencyRollup[] = [];
  let corroboratedPackages = 0;

  for (const [hash, obs] of groups) {
    const id = obs[0].identity!;
    const riskRank = Math.max(...obs.map((o) => RISK_RANK[o.risk]));
    const maxRisk = RISK_BANDS.find((r) => RISK_RANK[r] === riskRank) ?? 'low';

    const stateContributors = new Map<string, Set<string>>();
    let packageCorroborated = false;
    for (const o of obs) {
      let set = stateContributors.get(o.state);
      if (!set) {
        set = new Set();
        stateContributors.set(o.state, set);
      }
      set.add(o.contributorHash);
    }
    for (const set of stateContributors.values()) {
      if (set.size >= 2) {
        packageCorroborated = true;
        break;
      }
    }
    if (packageCorroborated) corroboratedPackages += 1;

    const signalCounts = new Map<string, number>();
    for (const o of obs) {
      for (const s of canonicalSignals(o.signals)) signalCounts.set(s, (signalCounts.get(s) ?? 0) + 1);
    }
    const signals = [...signalCounts.entries()]
      .map(([signal, observations]) => ({ signal, observations }))
      .sort((a, b) => b.observations - a.observations || a.signal.localeCompare(b.signal));

    const firstSeenAt = Math.min(...obs.map((o) => o.firstSeenAt));
    packages.push({
      packageIdentity: id.packageIdentity,
      packageIdentityHash: hash,
      ecosystem: id.ecosystem,
      packageName: id.package,
      packageVersion: id.version,
      packageHash: id.packageHash,
      evidenceCount: obs.length,
      distinctContributors: new Set(obs.map((o) => o.contributorHash)).size,
      distinctArtifacts: new Set(obs.map((o) => o.contentId)).size,
      firstSeenAt,
      mostRecentAt: Math.max(...obs.map((o) => o.firstSeenAt)),
      maxRisk,
      signals,
      corroborated: packageCorroborated,
    });
  }

  packages.sort(
    (a, b) =>
      RISK_RANK[b.maxRisk] - RISK_RANK[a.maxRisk] ||
      b.evidenceCount - a.evidenceCount ||
      a.firstSeenAt - b.firstSeenAt,
  );

  return { totalPackages: packages.length, corroboratedPackages, packages };
}

// ─── 4. Time-to-corroboration ────────────────────────────────────────────────

export interface CorroborationBucket {
  label: string;
  count: number;
}

export interface TimeToCorroborationBy {
  key: string;
  median: number;
  samples: number;
}

export interface TimeToCorroborationStats {
  median: number;
  mean: number;
  p95: number;
  min: number;
  max: number;
}

export type TimeToCorroboration =
  | {
      available: true;
      sampleCount: number;
      stats: TimeToCorroborationStats;
      buckets: CorroborationBucket[];
      bySignal: TimeToCorroborationBy[];
      byEcosystem: TimeToCorroborationBy[];
    }
  | { available: false; reason: string; sampleCount: number };

const TTC_BUCKETS: ReadonlyArray<readonly [string, number]> = [
  ['<1h', HOUR_MS],
  ['1-6h', 6 * HOUR_MS],
  ['6-24h', DAY_MS],
  ['1-3d', 3 * DAY_MS],
  ['3-7d', 7 * DAY_MS],
  ['>7d', Infinity],
];

interface CorroborationSample {
  contentId: string;
  firstSeen: number;
  corroboratedAt: number;
  ttcMs: number;
  signals: string[];
  ecosystems: string[];
}

function median(values: number[]): number {
  const sorted = values.slice().sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

function p95(values: number[]): number {
  const sorted = values.slice().sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1)];
}

function byGroup(samples: CorroborationSample[], groupOf: (s: CorroborationSample) => string[]): TimeToCorroborationBy[] {
  const groups = new Map<string, number[]>();
  for (const s of samples) {
    for (const key of groupOf(s)) {
      const list = groups.get(key);
      if (list) list.push(s.ttcMs);
      else groups.set(key, [s.ttcMs]);
    }
  }
  return [...groups.entries()]
    .map(([key, values]) => ({ key, median: median(values), samples: values.length }))
    .sort((a, b) => b.samples - a.samples || a.key.localeCompare(b.key));
}

export function computeTimeToCorroboration(
  records: ContentIntelRecord[],
  observations: EvidenceObservation[],
): TimeToCorroboration {
  const obsByContent = new Map<string, EvidenceObservation[]>();
  for (const o of observations) {
    const list = obsByContent.get(o.contentId);
    if (list) list.push(o);
    else obsByContent.set(o.contentId, [o]);
  }

  const samples: CorroborationSample[] = [];
  for (const rec of records) {
    const ev = (rec.revalidationHistory ?? []).find((e) => e.trigger === 'corroborated');
    if (!ev || typeof ev.at !== 'number' || typeof rec.firstSeen !== 'number') continue;
    const ttcMs = ev.at - rec.firstSeen;
    if (ttcMs < 0) continue;
    const obs = obsByContent.get(rec.contentId) ?? [];
    samples.push({
      contentId: rec.contentId,
      firstSeen: rec.firstSeen,
      corroboratedAt: ev.at,
      ttcMs,
      signals: canonicalSignals(obs.flatMap((o) => o.signals ?? [])),
      ecosystems: [...new Set(obs.map((o) => o.identity?.ecosystem).filter((e): e is string => !!e))],
    });
  }

  if (samples.length === 0) {
    return { available: false, reason: 'no-corroborated-records', sampleCount: 0 };
  }

  const values = samples.map((s) => s.ttcMs);
  const counts = new Map<string, number>();
  for (const s of samples) {
    const label = TTC_BUCKETS.find(([, limit]) => s.ttcMs < limit)?.[0] ?? '>7d';
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }

  return {
    available: true,
    sampleCount: samples.length,
    stats: {
      median: median(values),
      mean: values.reduce((a, b) => a + b, 0) / values.length,
      p95: p95(values),
      min: Math.min(...values),
      max: Math.max(...values),
    },
    buckets: TTC_BUCKETS.map(([label]) => ({ label, count: counts.get(label) ?? 0 })),
    bySignal: byGroup(samples, (s) => s.signals),
    byEcosystem: byGroup(samples, (s) => s.ecosystems),
  };
}

// ─── Facade (the only store access) ──────────────────────────────────────────

/** Read-only: enumerate the canonical records from the `content_intel` table. */
export function readAllContentIntelRecords(): ContentIntelRecord[] {
  try {
    const rows = getDb().prepare('SELECT record_json FROM content_intel').all() as Array<{ record_json: string }>;
    const out: ContentIntelRecord[] = [];
    for (const row of rows) {
      try {
        out.push(JSON.parse(row.record_json) as ContentIntelRecord);
      } catch {
        // skip corrupt/legacy-shape record
      }
    }
    return out;
  } catch {
    return [];
  }
}

export interface IntelligenceDashboard {
  generatedAt: number;
  windowDays: number;
  knowledgeGrowth: KnowledgeGrowth;
  topSignals: TopSignals;
  dependencyIntelligence: DependencyIntelligence;
  timeToCorroboration: TimeToCorroboration;
}

export function getIntelligenceDashboard(windowDays: number = 30): IntelligenceDashboard {
  const clamped = clampWindow(windowDays);
  const observations = getAllEvidenceObservations();
  const telemetry = getContentIntelContributionSnapshot(clamped);
  return {
    generatedAt: Date.now(),
    windowDays: clamped,
    knowledgeGrowth: computeKnowledgeGrowth(observations, telemetry, clamped),
    topSignals: computeTopSignals(observations),
    dependencyIntelligence: computeDependencyIntelligence(observations),
    timeToCorroboration: computeTimeToCorroboration(readAllContentIntelRecords(), observations),
  };
}
