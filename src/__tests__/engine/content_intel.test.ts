/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import { PRScannerService } from '../../core/engine/pr_scanner_service';
import { clearReputationCache } from '../../lib/scanner/reputation_cache';
import { getDb } from '../../lib/local-db';
import {
  normalizeIntegrity,
  deriveContentId,
  isContentIntelEnabled,
  nextState,
  stateFromRisk,
  riskFromRegistryEvidence,
  signRecord,
  verifyRecord,
  applyVerdict,
  isContentIntelHit,
  needsRevalidation,
  confidenceFromEvidence,
  recordContentIntel,
  lookupContentIntel,
  revokeContentIntel,
  touchContentIntel,
  clearContentIntelCache,
  CONTENT_INTEL_SCANNER_VERSION,
  DEFAULT_CONTENT_INTEL_TTL_MS,
  type ContentIntelEvidence,
  type ContentIntelRecord,
} from '../../lib/scanner/content_intel';
import {
  clearContentIntelTelemetry,
  getContentIntelTelemetrySnapshot,
} from '../../lib/scanner/content_intel_telemetry';

const KEY_HEX = 'a'.repeat(64);
const DAY = 24 * 60 * 60 * 1000;

function sriFromText(text: string): string {
  return `sha512-${crypto.createHash('sha512').update(text).digest('base64')}`;
}

function evidence(overrides: Partial<ContentIntelEvidence> = {}): ContentIntelEvidence {
  return { risk: 'low', manifestHash: 'hash123', alerts: [], deltas: [], ...overrides };
}

function manifest(version: string, scripts: Record<string, string>, integrity: string): any {
  return {
    name: 'pkg', version,
    scripts,
    dist: { integrity, unpackedSize: 100 * 1024 },
  };
}

function buildDoc(name: string, versions: Array<{ v: string; time: string; m: any }>): any {
  const versionsMap: Record<string, any> = {};
  const time: Record<string, string> = {};
  for (const entry of versions) {
    versionsMap[entry.v] = { name, version: entry.v, ...entry.m };
    time[entry.v] = entry.time;
  }
  const sorted = [...versions].sort((a, b) => (a.time < b.time ? -1 : 1));
  return { name, 'dist-tags': { latest: sorted[sorted.length - 1].v }, time, versions: versionsMap };
}

describe('content-intel: identity', () => {
  it('normalizes an npm SRI (sha512-base64) to the canonical content id', () => {
    const hex = crypto.createHash('sha512').update('payload').digest('hex');
    const sri = `sha512-${Buffer.from(hex, 'hex').toString('base64')}`;
    const base64 = sri.slice('sha512-'.length);
    expect(normalizeIntegrity(sri)).toBe(`sha512:${hex}`);
    expect(normalizeIntegrity(`sha512:${hex}`)).toBe(`sha512:${hex}`);
    expect(normalizeIntegrity(`SHA512-${base64}`)).toBe(`sha512:${hex}`);
  });

  it('rejects wrong algorithms and malformed integrity', () => {
    expect(normalizeIntegrity('sha256-abc')).toBeNull();
    expect(normalizeIntegrity('md5-abc')).toBeNull();
    expect(normalizeIntegrity('sha512-not!!base64')).toBeNull();
    expect(normalizeIntegrity('')).toBeNull();
    expect(normalizeIntegrity(null)).toBeNull();
  });

  it('deriveContentId is the identity normalizer', () => {
    const sri = sriFromText('x');
    expect(deriveContentId(sri)).toBe(normalizeIntegrity(sri));
  });
});

describe('content-intel: state machine', () => {
  it('walks UNKNOWN -> SCANNING -> verdict -> REVOKED', () => {
    expect(nextState('UNKNOWN', 'scan_started')).toBe('SCANNING');
    expect(nextState('SCANNING', 'verdict_malicious')).toBe('MALICIOUS');
    expect(nextState('MALICIOUS', 'revoke')).toBe('REVOKED');
  });

  it('accepts a direct verdict from UNKNOWN', () => {
    expect(nextState('UNKNOWN', 'verdict_safe')).toBe('KNOWN_SAFE');
    expect(nextState('UNKNOWN', 'verdict_suspicious')).toBe('SUSPICIOUS');
  });

  it('revalidation can correct a MALICIOUS verdict', () => {
    expect(nextState('MALICIOUS', 'rescan')).toBe('SCANNING');
    expect(nextState('SCANNING', 'verdict_safe')).toBe('KNOWN_SAFE');
  });

  it('a fresh analysis rescans a REVOKED record instead of throwing', () => {
    const revoked = { state: 'REVOKED' };
    expect(applyVerdict(revoked as any, { contentId: 'x', state: 'MALICIOUS', scannerVersion: '3.0', verified: true, evidence: evidence() }).state).toBe('MALICIOUS');
    expect(applyVerdict(revoked as any, { contentId: 'x', state: 'KNOWN_SAFE', scannerVersion: '3.0', verified: true, evidence: evidence() }).state).toBe('KNOWN_SAFE');
  });

  it('throws on an invalid transition', () => {
    expect(() => nextState('UNKNOWN', 'revoke')).toThrow();
    expect(() => nextState('KNOWN_SAFE', 'verdict_malicious')).toThrow();
  });

  it('maps risk to verdict', () => {
    expect(stateFromRisk('critical')).toBe('MALICIOUS');
    expect(stateFromRisk('high')).toBe('SUSPICIOUS');
    expect(stateFromRisk('medium')).toBe('SUSPICIOUS');
    expect(stateFromRisk('low')).toBe('KNOWN_SAFE');
  });
});

describe('content-intel: risk from registry evidence', () => {
  const crit = { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'x' } as any;
  const high = { type: 'X', severity: 'HIGH', riskLevel: 7, message: 'x' } as any;
  const med = { type: 'X', severity: 'MEDIUM', riskLevel: 5, message: 'x' } as any;

  it('the strongest signal wins', () => {
    expect(riskFromRegistryEvidence([], [crit])).toBe('critical');
    expect(riskFromRegistryEvidence([], [high])).toBe('high');
    expect(riskFromRegistryEvidence([], [med])).toBe('medium');
    expect(riskFromRegistryEvidence([], [])).toBe('low');
  });
});

describe('content-intel: signed records', () => {
  const KEY = Buffer.from(KEY_HEX, 'hex');

  it('sign/verify roundtrip and tamper detection', () => {
    const rec = signRecord({
      contentId: deriveContentId(sriFromText('p'))!,
      state: 'MALICIOUS',
      stateSince: 1, firstSeen: 1, lastSeen: 1,
      seenInRepoCount: 1, seenRepoKeys: ['a/b'],
      scannerVersion: CONTENT_INTEL_SCANNER_VERSION,
      verified: true,
      evidence: evidence({ risk: 'critical' }),
      evidenceHistory: [],
      revalidationHistory: [],
      confidenceHistory: [],
      signer: '',
    }, KEY, 'sentinel-cloud');
    expect(rec.signature).toBeTruthy();
    expect(verifyRecord(rec, KEY)).toBe(true);
    expect(verifyRecord({ ...rec, state: 'KNOWN_SAFE' }, KEY)).toBe(false);
    expect(verifyRecord({ ...rec, signature: '0'.repeat(64) }, KEY)).toBe(false);
    expect(verifyRecord(rec, Buffer.from('b'.repeat(64), 'hex'))).toBe(false);
  });

  it('revalidation on version bump, age, and pending state', () => {
    const rec = signRecord({
      contentId: deriveContentId(sriFromText('p'))!,
      state: 'KNOWN_SAFE',
      stateSince: 100, firstSeen: 100, lastSeen: 100,
      seenInRepoCount: 1, seenRepoKeys: [],
      scannerVersion: 'v1',
      verified: true,
      evidence: evidence(),
      evidenceHistory: [],
      revalidationHistory: [],
      confidenceHistory: [],
      signer: '',
    }, KEY, 'sentinel-cloud');
    expect(needsRevalidation(rec, 'v1', 1000, 200)).toBe(false);
    expect(needsRevalidation(rec, 'v2', 1000, 200)).toBe(true);
    expect(needsRevalidation(rec, 'v1', 50, 200)).toBe(true);
    expect(needsRevalidation({ ...rec, state: 'SCANNING' }, 'v1', 1000, 200)).toBe(true);
  });

  it('a hit requires a verified decisive verdict', () => {
    const rec = signRecord({
      contentId: deriveContentId(sriFromText('p'))!,
      state: 'KNOWN_SAFE',
      stateSince: 100, firstSeen: 100, lastSeen: 100,
      seenInRepoCount: 1, seenRepoKeys: [],
      scannerVersion: 'v1',
      verified: true,
      evidence: evidence(),
      evidenceHistory: [],
      revalidationHistory: [],
      confidenceHistory: [],
      signer: '',
    }, KEY, 'sentinel-cloud');
    expect(isContentIntelHit(rec, 'v1', 1000, 200)).toBe(true);
    expect(isContentIntelHit({ ...rec, verified: false }, 'v1', 1000, 200)).toBe(false);
    expect(isContentIntelHit({ ...rec, state: 'SCANNING' }, 'v1', 1000, 200)).toBe(false);
    expect(isContentIntelHit(null, 'v1', 1000, 200)).toBe(false);
  });

  it('applyVerdict re-affirms or corrects a decisive record instead of throwing', () => {
    const rec = applyVerdict(null, {
      contentId: 'sha512:' + '0'.repeat(128),
      state: 'KNOWN_SAFE',
      scannerVersion: 'v1',
      verified: true,
      evidence: evidence(),
      now: 100,
      repoKey: 'a/b',
    });
    expect(rec.state).toBe('KNOWN_SAFE');
    const reaffirmed = applyVerdict(rec, {
      contentId: rec.contentId,
      state: 'KNOWN_SAFE',
      scannerVersion: 'v1',
      verified: true,
      evidence: evidence(),
      now: 200,
      repoKey: 'a/b',
    });
    expect(reaffirmed.state).toBe('KNOWN_SAFE');
    expect(reaffirmed.firstSeen).toBe(100);
    expect(reaffirmed.stateSince).toBe(200);
    const corrected = applyVerdict(rec, {
      contentId: rec.contentId,
      state: 'MALICIOUS',
      scannerVersion: 'v1',
      verified: true,
      evidence: evidence({ risk: 'critical' }),
      now: 300,
    });
    expect(corrected.state).toBe('MALICIOUS');
  });
});

describe('content-intel: cumulative evidence history', () => {
  const KEY = Buffer.from(KEY_HEX, 'hex');
  const critAlert = { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'preinstall' } as any;
  const medAlert = { type: 'OBFUSCATION', severity: 'MEDIUM', riskLevel: 5, message: 'obf' } as any;

  beforeEach(() => {
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', KEY_HEX);
    clearContentIntelCache();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    clearContentIntelCache();
  });

  it('confidence is a documented heuristic, not a fabricated number', () => {
    expect(confidenceFromEvidence('KNOWN_SAFE', [], [])).toBe(0.5);
    const malicious = confidenceFromEvidence('MALICIOUS', [critAlert], [critAlert]);
    expect(malicious).toBeGreaterThan(0.9);
    expect(malicious).toBeLessThanOrEqual(0.98);
    expect(confidenceFromEvidence('KNOWN_SAFE', [critAlert], [])).toBeLessThan(0.5);
  });

  it('each analysis appends a signed snapshot; scanner upgrades drive revalidation', () => {
    const id = deriveContentId(sriFromText('history'))!;
    const v1 = recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: '3.0' })!;
    expect(v1.evidenceHistory).toHaveLength(1);
    expect(v1.revalidationHistory[0]).toMatchObject({ trigger: 'first_analysis', from: 'UNKNOWN', to: 'KNOWN_SAFE' });

    const v2 = recordContentIntel({ contentId: id, state: 'SUSPICIOUS', evidence: evidence({ risk: 'high', alerts: [medAlert] }), scannerVersion: '3.1' })!;
    expect(v2.evidenceHistory).toHaveLength(2);
    expect(v2.revalidationHistory[1]).toMatchObject({ trigger: 'scanner_upgrade', from: 'KNOWN_SAFE', to: 'SUSPICIOUS', scannerVersion: '3.1' });
    expect(v2.confidenceHistory[1].state).toBe('SUSPICIOUS');

    const v3 = recordContentIntel({ contentId: id, state: 'MALICIOUS', evidence: evidence({ risk: 'critical', alerts: [critAlert], deltas: [critAlert] }), scannerVersion: '3.2' })!;
    expect(v3.state).toBe('MALICIOUS');
    expect(v3.evidenceHistory.map((s) => s.state)).toEqual(['KNOWN_SAFE', 'SUSPICIOUS', 'MALICIOUS']);
    expect(v3.evidenceHistory[2]).toMatchObject({ risk: 'critical', alertCount: 1, deltaCount: 1, takeover: true });
    expect(v3.revalidationHistory.map((e) => e.trigger)).toEqual(['first_analysis', 'scanner_upgrade', 'scanner_upgrade']);
    expect(v3.confidenceHistory[2].confidence).toBeGreaterThan(v3.confidenceHistory[1].confidence);
    expect(v3.firstSeen).toBe(v1.firstSeen);

    const tampered = { ...v3, evidenceHistory: [...v3.evidenceHistory, { at: 1, scannerVersion: '0.1', state: 'MALICIOUS', risk: 'low', confidence: 0.1, alertCount: 0, deltaCount: 0, critical: 0, high: 0, medium: 0, low: 0, takeover: false }] } as ContentIntelRecord;
    expect(verifyRecord(tampered, KEY)).toBe(false);
  });

  it('history is capped so records stay bounded', () => {
    const id = deriveContentId(sriFromText('cap'))!;
    let rec: ContentIntelRecord | null = null;
    for (let i = 0; i < 40; i += 1) {
      rec = recordContentIntel({ contentId: id, state: i % 3 === 0 ? 'MALICIOUS' : 'KNOWN_SAFE', evidence: evidence(), scannerVersion: `3.${i}` });
    }
    expect(rec!.evidenceHistory).toHaveLength(32);
    expect(rec!.revalidationHistory).toHaveLength(32);
    expect(rec!.confidenceHistory).toHaveLength(32);
    expect(rec!.revalidationHistory[31].scannerVersion).toBe('3.39');
  });

  it('revocation appends a revocation event', () => {
    const id = deriveContentId(sriFromText('revoke-history'))!;
    recordContentIntel({ contentId: id, state: 'MALICIOUS', evidence: evidence({ risk: 'critical', alerts: [critAlert] }), scannerVersion: '3.0' });
    const revoked = revokeContentIntel(id)!;
    const last = revoked.revalidationHistory[revoked.revalidationHistory.length - 1];
    expect(last).toMatchObject({ trigger: 'revocation', from: 'MALICIOUS', to: 'REVOKED' });
    expect(revoked.evidenceHistory).toHaveLength(1);
  });

  it('records persisted before the history model still load (backfilled) and serve as hits', () => {
    const id = deriveContentId(sriFromText('legacy'))!;
    const legacy = signRecord({
      contentId: id, state: 'KNOWN_SAFE', stateSince: Date.now(), firstSeen: Date.now(), lastSeen: Date.now(),
      seenInRepoCount: 1, seenRepoKeys: ['acme/repo'], scannerVersion: CONTENT_INTEL_SCANNER_VERSION,
      verified: true, evidence: evidence(), signer: '',
    } as Omit<ContentIntelRecord, 'signature'>, KEY, 'sentinel-cloud');
    getDb().prepare(
      `INSERT OR REPLACE INTO content_intel (content_id, record_json, state, updated_at) VALUES (?, ?, ?, ?)`,
    ).run(id, JSON.stringify(legacy), legacy.state, legacy.lastSeen);
    const loaded = lookupContentIntel(id);
    expect(loaded).not.toBeNull();
    expect(loaded!.evidenceHistory).toEqual([]);
    expect(loaded!.revalidationHistory).toEqual([]);
    expect(loaded!.confidenceHistory).toEqual([]);
    expect(isContentIntelHit(loaded, CONTENT_INTEL_SCANNER_VERSION)).toBe(true);
  });

  it('a history row is signed: tampering an old snapshot is rejected', () => {
    const id = deriveContentId(sriFromText('history-tamper'))!;
    const rec = recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: '3.0' })!;
    const tampered = { ...rec, evidenceHistory: [{ ...rec.evidenceHistory[0], state: 'MALICIOUS' }] } as ContentIntelRecord;
    expect(verifyRecord(tampered, KEY)).toBe(false);
    clearContentIntelCache();
    getDb().prepare(
      `INSERT OR REPLACE INTO content_intel (content_id, record_json, state, updated_at) VALUES (?, ?, ?, ?)`,
    ).run(id, JSON.stringify(tampered), 'MALICIOUS', Date.now());
    expect(lookupContentIntel(id)).toBeNull();
  });
});

describe('content-intel: store', () => {
  beforeEach(() => {
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', KEY_HEX);
    clearContentIntelCache();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    clearContentIntelCache();
  });

  it('is disabled without an HMAC key (an unsigned cache is never trusted)', () => {
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', '');
    expect(isContentIntelEnabled()).toBe(false);
    const id = deriveContentId(sriFromText('p'))!;
    expect(recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence() })).toBeNull();
    expect(lookupContentIntel(id)).toBeNull();
  });

  it('records a verdict, transitions on re-record, and touches seen repos', () => {
    const id = deriveContentId(sriFromText('p'))!;
    const r1 = recordContentIntel({ contentId: id, state: 'MALICIOUS', evidence: evidence({ risk: 'critical' }), repoKey: 'a/b' })!;
    expect(r1.state).toBe('MALICIOUS');
    expect(lookupContentIntel(id)?.state).toBe('MALICIOUS');
    expect(r1.seenInRepoCount).toBe(1);

    const r2 = recordContentIntel({ contentId: id, state: 'MALICIOUS', evidence: evidence({ risk: 'critical' }), repoKey: 'c/d' })!;
    expect(r2.seenInRepoCount).toBe(2);
    expect(r2.firstSeen).toBe(r1.firstSeen);

    touchContentIntel(id, 'c/d');
    expect(lookupContentIntel(id)?.seenInRepoCount).toBe(2);

    const revoked = revokeContentIntel(id)!;
    expect(revoked.state).toBe('REVOKED');
    expect(isContentIntelHit(lookupContentIntel(id), CONTENT_INTEL_SCANNER_VERSION)).toBe(false);
  });

  it('a tampered SQLite row is never read back (deleted as a miss)', () => {
    const id = deriveContentId(sriFromText('p'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence() });
    clearContentIntelCache();
    getDb().prepare(
      `INSERT OR REPLACE INTO content_intel (content_id, record_json, state, updated_at) VALUES (?, ?, ?, ?)`,
    ).run(id, JSON.stringify({
      contentId: id, state: 'MALICIOUS', stateSince: 1, firstSeen: 1, lastSeen: 1,
      seenInRepoCount: 0, seenRepoKeys: [], scannerVersion: 'v1', verified: true,
      evidence: evidence({ risk: 'critical' }), signer: 'sentinel-cloud', signature: '0'.repeat(64),
    }), 'MALICIOUS', Date.now());
    expect(lookupContentIntel(id)).toBeNull();
    const row = getDb().prepare('SELECT content_id FROM content_intel WHERE content_id = ?').get(id);
    expect(row).toBeUndefined();
  });
});

describe('content-intel: e2e wiring (identity replay across names)', () => {
  const SRI_MAL = sriFromText('chaindrop-malicious-payload');
  const SRI_STALE = sriFromText('stale-payload');
  const registryDocs = new Map<string, any>();
  let fetchCount = 0;
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', KEY_HEX);
    clearContentIntelCache();
    clearReputationCache();
    clearContentIntelTelemetry();
    fetchCount = 0;

    registryDocs.set('chaindrop-dep', buildDoc('chaindrop-dep', [
      { v: '1.0.0', time: '2026-03-01T00:00:00.000Z', m: { name: 'chaindrop-dep', version: '1.0.0', scripts: { test: 'jest' }, dist: { integrity: sriFromText('clean'), unpackedSize: 50 * 1024 } } },
      { v: '2.0.0', time: '2026-08-04T09:00:00.000Z', m: { name: 'chaindrop-dep', version: '2.0.0', scripts: { preinstall: 'node setup.mjs', test: 'node --test' }, dist: { integrity: SRI_MAL, unpackedSize: 3 * 1024 * 1024 } } },
    ]));

    // Same bytes republished under a different name (publish→depublish→republish).
    registryDocs.set('mirror-dep', buildDoc('mirror-dep', [
      { v: '1.0.0', time: '2026-08-05T00:00:00.000Z', m: { name: 'mirror-dep', version: '1.0.0', scripts: { preinstall: 'node setup.mjs', test: 'node --test' }, dist: { integrity: SRI_MAL, unpackedSize: 3 * 1024 * 1024 } } },
    ]));

    registryDocs.set('stale-dep', buildDoc('stale-dep', [
      { v: '1.0.0', time: '2026-08-05T00:00:00.000Z', m: { name: 'stale-dep', version: '1.0.0', scripts: { test: 'jest' }, dist: { integrity: SRI_STALE, unpackedSize: 5000 } } },
    ]));

    registryDocs.set('noid-dep', buildDoc('noid-dep', [
      { v: '1.0.0', time: '2026-08-05T00:00:00.000Z', m: { name: 'noid-dep', version: '1.0.0', scripts: { test: 'jest' }, dist: { unpackedSize: 5000 } } },
    ]));

    fetchMock = vi.fn(async (input: any) => {
      fetchCount += 1;
      const url = String(input);
      if (url.startsWith('https://registry.npmjs.org/')) {
        const name = decodeURIComponent(url.replace('https://registry.npmjs.org/', ''));
        const doc = registryDocs.get(name);
        if (!doc) return { ok: false, status: 404, json: async () => ({}) } as any;
        return { ok: true, status: 200, json: async () => doc } as any;
      }
      return { ok: true, status: 200, text: async () => '' } as any;
    });
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    clearContentIntelCache();
    clearReputationCache();
    clearContentIntelTelemetry();
  });

  it('records a signed verdict on a fresh analysis', async () => {
    const res = await PRScannerService.inspectRegistryDependencyWithCache('chaindrop-dep', '2.0.0', null, 'acme/repo');
    expect(res.cached).toBe(false);
    expect(res.deltas.some((d) => d.type === 'EVOLUTION_NEW_LIFECYCLE_HOOK')).toBe(true);

    const rec = lookupContentIntel(deriveContentId(SRI_MAL)!);
    expect(rec?.state).toBe('MALICIOUS');
    expect(rec?.verified).toBe(false);
    expect((rec?.evidence.alerts ?? []).length + (rec?.evidence.deltas ?? []).length).toBeGreaterThan(0);
    expect(rec?.evidenceHistory).toHaveLength(1);
    expect(rec?.revalidationHistory[0]).toMatchObject({ trigger: 'first_analysis', to: 'MALICIOUS' });
    expect(rec?.evidenceHistory[0].takeover).toBe(true);

    const snap = getContentIntelTelemetrySnapshot(30);
    expect(snap.cacheMisses).toBe(1);
    expect(snap.newContentIds).toBe(1);
  });

  it('a single unverified observation is never replayed across tenants — the second consumer re-analyzes', async () => {
    const first = await PRScannerService.inspectRegistryDependencyWithCache('chaindrop-dep', '2.0.0', null, 'acme/repo');
    const fetchesAfterFirst = fetchCount;

    // A DIFFERENT tenant/repo sees the same published bytes under a new name.
    // Decision Integrity: one observation is attacker-influenceable (the manifest
    // is publishable), so the second consumer must NOT be served its verdict —
    // it re-analyzes and only accumulates a second, still-unverified observation.
    const mirror = await PRScannerService.inspectRegistryDependencyWithCache('mirror-dep', '1.0.0', null, 'other/org');
    expect(mirror.cached).toBe(false);
    expect(mirror.alerts).toEqual(first.alerts);
    expect(fetchCount).toBe(fetchesAfterFirst + 1);

    const recAfter = lookupContentIntel(deriveContentId(SRI_MAL)!)!;
    expect(recAfter.verified).toBe(false);
    expect(recAfter.seenInRepoCount).toBe(2);
    expect(recAfter.evidenceHistory).toHaveLength(2);

    const snap = getContentIntelTelemetrySnapshot(30);
    expect(snap.cacheHits).toBe(0);
    expect(snap.cacheMisses).toBe(2);
    expect(snap.bytesSaved).toBe(0);
    expect(snap.knownContentIds).toBe(1);
    expect(snap.cacheHitRatio).toBe(0);
    // No verdict was ever SERVED: the unverified record can't produce a cache hit,
    // so the served-state distribution must be empty even though content is MALICIOUS.
    expect(snap.stateDistribution.malicious.count).toBe(0);
  });

  it('a stale verdict forces re-analysis and refreshes the record', async () => {
    const id = deriveContentId(SRI_STALE)!;
    recordContentIntel({
      contentId: id,
      state: 'KNOWN_SAFE',
      evidence: evidence(),
      verified: true,
      now: Date.now() - 8 * DAY,
    });

    const res = await PRScannerService.inspectRegistryDependencyWithCache('stale-dep', '1.0.0', null, 'acme/repo');
    expect(res.cached).toBe(false);
    const refreshed = lookupContentIntel(id);
    expect(refreshed).not.toBeNull();
    expect(refreshed!.stateSince).toBeGreaterThan(Date.now() - DAY);
    expect(refreshed!.revalidationHistory[1]).toMatchObject({ trigger: 'ttl_expiry', from: 'KNOWN_SAFE', to: 'KNOWN_SAFE' });

    const snap = getContentIntelTelemetrySnapshot(30);
    expect(snap.ttlExpiries).toBe(1);
    expect(snap.revalidations).toBe(1);
    expect(snap.cacheMisses).toBe(1);
    expect(snap.missReasons.cacheExpired).toBe(1);
  });

  it('a scanner upgrade invalidates the cached verdict and is attributed as a miss reason', async () => {
    const id = deriveContentId(SRI_MAL)!;
    recordContentIntel({
      contentId: id,
      state: 'KNOWN_SAFE',
      evidence: evidence(),
      verified: true,
      scannerVersion: '0.1.0',
    });

    const res = await PRScannerService.inspectRegistryDependencyWithCache('chaindrop-dep', '2.0.0', null, 'acme/repo');
    expect(res.cached).toBe(false);

    const refreshed = lookupContentIntel(id)!;
    expect(refreshed.revalidationHistory[1]).toMatchObject({ trigger: 'scanner_upgrade', from: 'KNOWN_SAFE', to: 'MALICIOUS' });

    const snap = getContentIntelTelemetrySnapshot(30);
    expect(snap.missReasons.cacheScannerUpgrade).toBe(1);
  });

  it('a revoked record is never served and is attributed as a revoked miss', async () => {
    const id = deriveContentId(SRI_MAL)!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), verified: true });

    revokeContentIntel(id);

    const res = await PRScannerService.inspectRegistryDependencyWithCache('chaindrop-dep', '2.0.0', null, 'acme/repo');
    expect(res.cached).toBe(false);

    const snap = getContentIntelTelemetrySnapshot(30);
    expect(snap.missReasons.cacheRevoked).toBe(1);
  });

  it('the reputation cache still serves the same-name fast path with zero registry fetches', async () => {
    await PRScannerService.inspectRegistryDependencyWithCache('chaindrop-dep', '2.0.0', null, 'acme/repo');
    const before = fetchCount;
    const again = await PRScannerService.inspectRegistryDependencyWithCache('chaindrop-dep', '2.0.0', null, 'acme/repo');
    expect(again.cached).toBe(true);
    expect(fetchCount).toBe(before);

    const snap = getContentIntelTelemetrySnapshot(30);
    expect(snap.reputationHits).toBe(1);
    expect(snap.downloadsSkipped).toBe(1);
  });

  it('registry without dist.integrity is a silent no-op for content-intel', async () => {
    const res = await PRScannerService.inspectRegistryDependencyWithCache('noid-dep', '1.0.0', null, 'acme/repo');
    expect(res.cached).toBe(false);
    expect(isContentIntelEnabled()).toBe(true);
    expect(lookupContentIntel('sha512:' + '0'.repeat(128))).toBeNull();
  });
});
