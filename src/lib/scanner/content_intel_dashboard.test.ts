import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import path from 'path';
import fs from 'fs';
import Database from 'better-sqlite3';
import { derivePackageIdentity } from '../../lib/scanner/signals';
import type {
  ContentIntelEvidence,
  ContentIntelRecord,
  RevalidationTrigger,
  RiskBand,
} from '../../lib/scanner/content_intel';
import {
  evidenceFingerprint,
  addEvidenceObservation,
  clearEvidencePool,
  getAllEvidenceObservations,
  type EvidenceObservation,
} from '../../lib/scanner/content_intel_evidence';
import {
  computeKnowledgeGrowth,
  computeTopSignals,
  computeDependencyIntelligence,
  computeTimeToCorroboration,
} from '../../lib/scanner/content_intel_dashboard';
import type { ContributionTelemetrySnapshot } from '../../lib/scanner/content_intel_contribution_telemetry';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-content-intel-dashboard.db');
const DAY_MS = 24 * 60 * 60 * 1000;

let db: Database.Database;

vi.mock('@/lib/local-db', async () => {
  const actual = await vi.importActual('@/lib/local-db');
  const origGetDb = (actual as { getDb: () => Database.Database }).getDb;
  return {
    ...(actual as object),
    getDb: () => db || origGetDb(),
  };
});

beforeEach(() => {
  db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
  clearEvidencePool();
});

afterEach(() => {
  try {
    db.close();
  } catch {
    // already closed
  }
  try {
    fs.unlinkSync(TEST_DB_PATH);
  } catch {
    // never created / WAL remnants
  }
});

function makeEvidence(risk: RiskBand = 'medium', message = 'preinstall'): ContentIntelEvidence {
  return {
    risk,
    manifestHash: 'a'.repeat(24),
    alerts: [
      { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'HIGH', riskLevel: risk === 'critical' ? 9 : 7, message },
    ],
    deltas: [],
  };
}

function observation(overrides: Partial<EvidenceObservation> & { contentId: string }): EvidenceObservation {
  const evidence = overrides.evidence ?? makeEvidence();
  return {
    contentId: overrides.contentId,
    evidenceFingerprint: overrides.evidenceFingerprint ?? evidenceFingerprint(evidence),
    state: overrides.state ?? 'SUSPICIOUS',
    risk: overrides.risk ?? evidence.risk,
    scannerVersion: overrides.scannerVersion ?? '1.0.0',
    contributorHash: overrides.contributorHash ?? 'contrib-x',
    firstSeenAt: overrides.firstSeenAt ?? 1000,
    count: overrides.count ?? 1,
    evidence,
    signals: overrides.signals,
    identity: overrides.identity,
  };
}

function emptyTelemetry(windowDays: number, now: number): ContributionTelemetrySnapshot {
  const dailySeries = [];
  for (let d = windowDays - 1; d >= 0; d--) {
    const day = new Date(now - d * DAY_MS).toISOString().slice(0, 10);
    dailySeries.push({
      day,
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
    });
  }
  return {
    windowDays,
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
    avgDurationMs: 0,
    p95DurationMs: 0,
    dailySeries,
    distinctContributors: 0,
  };
}

function makeRecord(
  contentId: string,
  firstSeen: number,
  history: Array<{ at: number; trigger: RevalidationTrigger }>,
): ContentIntelRecord {
  return {
    contentId,
    state: 'MALICIOUS',
    stateSince: firstSeen,
    firstSeen,
    lastSeen: firstSeen,
    seenInRepoCount: 0,
    seenRepoKeys: [],
    scannerVersion: '1.0.0',
    verified: false,
    evidence: makeEvidence('critical'),
    signer: '',
    signature: '',
    evidenceHistory: [],
    revalidationHistory: history.map((h) => ({
      at: h.at,
      trigger: h.trigger,
      from: 'UNKNOWN',
      to: 'MALICIOUS',
      scannerVersion: '1.0.0',
    })),
    confidenceHistory: [],
  };
}

describe('computeKnowledgeGrowth', () => {
  const now = Date.UTC(2026, 0, 10, 12, 0, 0);
  const day6 = Date.UTC(2026, 0, 6, 0, 0, 0);
  const day8 = Date.UTC(2026, 0, 8, 0, 0, 0);
  const p1 = derivePackageIdentity({ ecosystem: 'npm', package: 'p1', version: '1.0.0' });
  const p2 = derivePackageIdentity({ ecosystem: 'npm', package: 'p2' });

  it('counts new evidence/artifacts/packages per first-seen day', () => {
    const observations = [
      observation({ contentId: 'A', contributorHash: 'x', firstSeenAt: day6 + 1000, identity: p1 }),
      observation({ contentId: 'A', contributorHash: 'y', firstSeenAt: day6 + 2000, identity: p1 }),
      observation({ contentId: 'B', contributorHash: 'x', firstSeenAt: day6 + 3000, identity: p2 }),
      observation({ contentId: 'C', contributorHash: 'z', firstSeenAt: day8 + 1000 }),
    ];
    const kg = computeKnowledgeGrowth(observations, emptyTelemetry(7, now), 7, now);

    expect(kg.windowDays).toBe(7);
    expect(kg.totals).toMatchObject({ evidence: 4, artifacts: 3, packages: 2, contributors: 3 });

    const byDay = new Map(kg.dailySeries.map((p) => [p.day, p]));
    const day6Key = new Date(day6).toISOString().slice(0, 10);
    const day8Key = new Date(day8).toISOString().slice(0, 10);
    expect(byDay.get(day6Key)).toMatchObject({ newEvidence: 3, newArtifacts: 2, newPackages: 2 });
    expect(byDay.get(day8Key)).toMatchObject({ newEvidence: 1, newArtifacts: 1, newPackages: 0 });
  });

  it('carries corroborated/applied/duplicate from telemetry', () => {
    const observations = [
      observation({ contentId: 'A', contributorHash: 'x', firstSeenAt: day6 + 1000, identity: p1 }),
    ];
    const telemetry = emptyTelemetry(7, now);
    const day6Key = new Date(day6).toISOString().slice(0, 10);
    const point = telemetry.dailySeries.find((p) => p.day === day6Key)!;
    point.total = 10;
    point.applied = 5;
    point.duplicate = 1;
    point.corroborated = 2;
    telemetry.total = 10;
    telemetry.applied = 5;
    telemetry.duplicate = 1;
    telemetry.corroborated = 2;

    const kg = computeKnowledgeGrowth(observations, telemetry, 7, now);
    const byDay = new Map(kg.dailySeries.map((p) => [p.day, p]));

    expect(kg.totals).toMatchObject({ corroborated: 2, applied: 5, duplicateRate: 0.1 });
    expect(byDay.get(day6Key)).toMatchObject({ corroborated: 2, applied: 5, duplicateRate: 0.1 });
  });

  it('attributes artifacts/packages to their earliest first-seen day regardless of input order', () => {
    const day7 = Date.UTC(2026, 0, 7, 0, 0, 0);
    const observations = [
      observation({ contentId: 'A', contributorHash: 'x', firstSeenAt: day7 + 1000, identity: p1 }),
      observation({ contentId: 'A', contributorHash: 'y', firstSeenAt: day6 + 1000, identity: p1 }),
      observation({ contentId: 'B', contributorHash: 'z', firstSeenAt: day8 + 1000 }),
    ];
    const kg = computeKnowledgeGrowth(observations, emptyTelemetry(7, now), 7, now);
    const day6Key = new Date(day6).toISOString().slice(0, 10);
    const day7Key = new Date(day7).toISOString().slice(0, 10);
    const day8Key = new Date(day8).toISOString().slice(0, 10);
    const byDay = new Map(kg.dailySeries.map((p) => [p.day, p]));

    // 'A' first appeared on day6 even though it was iterated after its day7 row.
    expect(byDay.get(day6Key)).toMatchObject({ newEvidence: 1, newArtifacts: 1, newPackages: 1 });
    expect(byDay.get(day7Key)).toMatchObject({ newEvidence: 1, newArtifacts: 0, newPackages: 0 });
    expect(byDay.get(day8Key)).toMatchObject({ newEvidence: 1, newArtifacts: 1, newPackages: 0 });
    expect(kg.totals).toMatchObject({ evidence: 3, artifacts: 2, packages: 1 });
  });
});

describe('computeTopSignals', () => {
  it('aggregates canonicalized signal frequency and co-occurrence', () => {
    const observations = [
      observation({
        contentId: 'A',
        signals: ['child_process', 'network', 'credential_access'],
      }),
      observation({
        contentId: 'B',
        signals: ['network', 'child_process'],
      }),
      observation({ contentId: 'C' }),
    ];
    const top = computeTopSignals(observations);

    expect(top.totalObservations).toBe(3);
    expect(top.observationsWithSignals).toBe(2);
    expect(top.frequency).toEqual([
      { signal: 'child_process', observations: 2 },
      { signal: 'network', observations: 2 },
      { signal: 'credential_access', observations: 1 },
    ]);
    expect(top.coOccurrence).toEqual([
      { pair: ['child_process', 'network'], observations: 2 },
      { pair: ['child_process', 'credential_access'], observations: 1 },
      { pair: ['credential_access', 'network'], observations: 1 },
    ]);
  });
});

describe('computeDependencyIntelligence', () => {
  it('groups by package identity and requires distinct contributors for corroboration', () => {
    const p1 = derivePackageIdentity({ ecosystem: 'npm', package: 'p1' });
    const p2 = derivePackageIdentity({ ecosystem: 'pip', package: 'p2', version: '2.0.0' });
    const observations = [
      observation({
        contentId: 'A',
        contributorHash: 'x',
        state: 'MALICIOUS',
        risk: 'critical',
        firstSeenAt: 1000,
        identity: p1,
      }),
      observation({
        contentId: 'A',
        contributorHash: 'y',
        state: 'SUSPICIOUS',
        risk: 'high',
        firstSeenAt: 2000,
        identity: p1,
      }),
      observation({
        contentId: 'B',
        contributorHash: 'z',
        state: 'MALICIOUS',
        risk: 'medium',
        firstSeenAt: 3000,
        identity: p1,
      }),
      observation({
        contentId: 'C',
        contributorHash: 'x',
        state: 'KNOWN_SAFE',
        risk: 'low',
        firstSeenAt: 4000,
        identity: p2,
      }),
      observation({
        contentId: 'C',
        contributorHash: 'x',
        state: 'KNOWN_SAFE',
        risk: 'low',
        firstSeenAt: 5000,
        identity: p2,
      }),
    ];
    const di = computeDependencyIntelligence(observations);

    expect(di.totalPackages).toBe(2);
    expect(di.corroboratedPackages).toBe(1);

    const rollup1 = di.packages.find((p) => p.packageIdentityHash === p1.packageIdentityHash)!;
    expect(rollup1).toMatchObject({
      packageIdentity: 'npm/p1@ANY',
      ecosystem: 'npm',
      evidenceCount: 3,
      distinctContributors: 3,
      distinctArtifacts: 2,
      firstSeenAt: 1000,
      mostRecentAt: 3000,
      maxRisk: 'critical',
      corroborated: true,
    });

    const rollup2 = di.packages.find((p) => p.packageIdentityHash === p2.packageIdentityHash)!;
    expect(rollup2).toMatchObject({
      packageIdentity: 'pip/p2@2.0.0',
      ecosystem: 'pip',
      evidenceCount: 2,
      distinctContributors: 1,
      distinctArtifacts: 1,
      maxRisk: 'low',
      corroborated: false,
    });

    expect(di.packages[0].packageIdentityHash).toBe(p1.packageIdentityHash);
  });
});

describe('computeTimeToCorroboration', () => {
  it('uses the persisted corroboration event minus firstSeen', () => {
    const rec1 = makeRecord('A', 1000, [{ at: 13000, trigger: 'corroborated' }]);
    const rec2 = makeRecord('B', 5000, [{ at: 5000 + 3600000, trigger: 'corroborated' }]);
    const rec3 = makeRecord('C', 2000, [{ at: 3000, trigger: 'first_analysis' }]);
    const observations = [
      observation({
        contentId: 'A',
        signals: ['network'],
        identity: derivePackageIdentity({ ecosystem: 'npm', package: 'p1' }),
      }),
      observation({ contentId: 'B' }),
    ];

    const ttc = computeTimeToCorroboration([rec3, rec2, rec1], observations);

    expect(ttc.available).toBe(true);
    if (!ttc.available) return;
    expect(ttc.sampleCount).toBe(2);
    expect(ttc.stats).toEqual({
      median: 3600000,
      mean: 1806000,
      p95: 3600000,
      min: 12000,
      max: 3600000,
    });
    expect(ttc.buckets).toEqual([
      { label: '<1h', count: 1 },
      { label: '1-6h', count: 1 },
      { label: '6-24h', count: 0 },
      { label: '1-3d', count: 0 },
      { label: '3-7d', count: 0 },
      { label: '>7d', count: 0 },
    ]);
    expect(ttc.bySignal).toEqual([{ key: 'network', median: 12000, samples: 1 }]);
    expect(ttc.byEcosystem).toEqual([{ key: 'npm', median: 12000, samples: 1 }]);
  });

  it('is unavailable when no persisted corroboration event exists', () => {
    const rec = makeRecord('A', 1000, [{ at: 3000, trigger: 'first_analysis' }]);
    const ttc = computeTimeToCorroboration([rec], []);

    expect(ttc).toEqual({ available: false, reason: 'no-corroborated-records', sampleCount: 0 });
  });
});

describe('evidence pool integration (dedupe)', () => {
  const now = Date.UTC(2026, 0, 10, 12, 0, 0);
  const day6 = Date.UTC(2026, 0, 6, 0, 0, 0);
  const day8 = Date.UTC(2026, 0, 8, 0, 0, 0);

  it('duplicate observations never inflate new-evidence counts', () => {
    const first = makeEvidence('high', 'first');
    const second = makeEvidence('high', 'second');
    const fp = evidenceFingerprint(first);

    addEvidenceObservation('A', {
      evidenceFingerprint: fp,
      state: 'SUSPICIOUS',
      risk: 'high',
      scannerVersion: '1.0.0',
      contributorHash: 'x',
      firstSeenAt: day6,
      count: 1,
      evidence: first,
    });
    // Identical dedupe key (same contentId/fingerprint/state) → no-op.
    addEvidenceObservation('A', {
      evidenceFingerprint: fp,
      state: 'SUSPICIOUS',
      risk: 'high',
      scannerVersion: '1.0.0',
      contributorHash: 'y',
      firstSeenAt: day6 + 5000,
      count: 1,
      evidence: first,
    });
    // Different evidence → new row.
    addEvidenceObservation('A', {
      evidenceFingerprint: evidenceFingerprint(second),
      state: 'SUSPICIOUS',
      risk: 'high',
      scannerVersion: '1.0.0',
      contributorHash: 'y',
      firstSeenAt: day8,
      count: 1,
      evidence: second,
    });

    const all = getAllEvidenceObservations();
    expect(all).toHaveLength(2);

    const kg = computeKnowledgeGrowth(all, emptyTelemetry(7, now), 7, now);
    expect(kg.totals.evidence).toBe(2);
    expect(kg.totals.artifacts).toBe(1);
    const day6Key = new Date(day6).toISOString().slice(0, 10);
    const day8Key = new Date(day8).toISOString().slice(0, 10);
    const byDay = new Map(kg.dailySeries.map((p) => [p.day, p]));
    expect(byDay.get(day6Key)!.newEvidence).toBe(1);
    expect(byDay.get(day8Key)!.newEvidence).toBe(1);
  });
});
