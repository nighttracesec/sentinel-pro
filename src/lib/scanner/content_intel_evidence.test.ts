import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import Database from 'better-sqlite3';
import {
  MIN_CORROBORATION,
  VERDICT_RANK,
  LEGACY_CONTRIBUTOR_PREFIX,
  evidenceFingerprint,
  canonicalJson,
  canonicalEvidenceFingerprint,
  contributorHash,
  decideCanonicalUpgrade,
  runEvidencePoolMigration,
  clearEvidencePool,
  getEvidenceObservations,
  getObservationsByPackage,
  getPackageIdentitiesForContent,
  hasEvidenceObservation,
  addEvidenceObservation,
  type EvidenceObservation,
} from '../../lib/scanner/content_intel_evidence';
import type { ContentIntelEvidence, ContentIntelRecord } from '../../lib/scanner/content_intel';
import { reputationManifestHash } from '../../lib/scanner/reputation_cache';
import { derivePackageIdentity } from '../../lib/scanner/signals';
import type { RegistryManifestAlert } from '../../lib/scanner/registry_manifest';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-content-intel-evidence.db');

let db: Database.Database;

vi.mock('@/lib/local-db', async () => {
  const actual = await vi.importActual('@/lib/local-db');
  const origGetDb = (actual as { getDb: () => Database.Database }).getDb;
  return {
    ...(actual as object),
    getDb: () => db || origGetDb(),
  };
});

function createSqliteDb(): Database.Database {
  const testDb = new Database(TEST_DB_PATH);
  testDb.pragma('journal_mode = WAL');
  testDb.exec(`
    CREATE TABLE IF NOT EXISTS content_intel (
      content_id TEXT PRIMARY KEY,
      record_json TEXT NOT NULL,
      state TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );
  `);
  return testDb;
}

function makeEvidence(message = 'preinstall'): ContentIntelEvidence {
  const alerts: RegistryManifestAlert[] = [
    { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message },
  ];
  const deltas: never[] = [];
  return { risk: 'critical', manifestHash: reputationManifestHash(alerts, deltas), alerts, deltas };
}

function obs(
  contentId: string,
  overrides: Partial<EvidenceObservation> = {},
): EvidenceObservation {
  return {
    contentId,
    evidenceFingerprint: overrides.evidenceFingerprint ?? evidenceFingerprint(makeEvidence()),
    state: overrides.state ?? 'MALICIOUS',
    risk: overrides.risk ?? 'critical',
    scannerVersion: overrides.scannerVersion ?? '1.0.0',
    contributorHash: overrides.contributorHash ?? contributorHash('scanner-x'),
    firstSeenAt: overrides.firstSeenAt ?? 1000,
    count: overrides.count ?? 1,
    evidence: overrides.evidence ?? makeEvidence(),
    signals: overrides.signals,
    identity: overrides.identity,
  };
}

function fakeRecord(state: ContentIntelRecord['state'], verified = false): ContentIntelRecord {
  return { contentId: 'x', state, verified, evidence: makeEvidence() } as ContentIntelRecord;
}

describe('evidenceFingerprint / contributorHash', () => {
  it('fingerprint is stable for identical evidence and differs when alerts change', () => {
    const ev = makeEvidence();
    expect(evidenceFingerprint(ev)).toBe(evidenceFingerprint(ev));
    expect(evidenceFingerprint(ev)).toMatch(/^[0-9a-f]{64}$/);
    expect(evidenceFingerprint(ev)).not.toBe(evidenceFingerprint(makeEvidence('different')));
  });

  it('contributorHash is deterministic, hides the raw id, and differs across ids', () => {
    const a = contributorHash('user-1');
    const b = contributorHash('user-1');
    expect(a).toBe(b);
    expect(a).not.toContain('user-1');
    expect(a).not.toBe(contributorHash('user-2'));
  });
});

describe('N3.2 canonical serialization (order-independent fingerprint)', () => {
  it('canonicalJson is identical for the same object with different key orders', () => {
    const a = { b: 1, a: 2, c: { z: [1, 2], y: 'x' } };
    const b = { c: { y: 'x', z: [1, 2] }, a: 2, b: 1 };
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(canonicalJson(a)).toBe('{"a":2,"b":1,"c":{"y":"x","z":[1,2]}}');
  });

  it('canonicalJson preserves array order (alerts/deltas order is meaningful)', () => {
    expect(canonicalJson([1, 2])).toBe('[1,2]');
    expect(canonicalJson([1, 2])).not.toBe(canonicalJson([2, 1]));
  });

  it('same alerts/deltas in different key orders produce the SAME fingerprint', () => {
    const alerts: RegistryManifestAlert[] = [
      { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'preinstall', category: 'hooks' },
    ];
    const deltas: never[] = [];
    const a: ContentIntelEvidence = { risk: 'critical', manifestHash: 'x'.repeat(24), alerts, deltas };
    const b: ContentIntelEvidence = {
      risk: 'critical',
      manifestHash: 'x'.repeat(24),
      alerts: alerts.map(({ type, severity, riskLevel, category, message }) => ({ message, category, riskLevel, severity, type })),
      deltas,
    };
    expect(canonicalEvidenceFingerprint(a)).toBe(canonicalEvidenceFingerprint(b));
    expect(canonicalEvidenceFingerprint(a)).toMatch(/^[0-9a-f]{64}$/);
    expect(evidenceFingerprint(a)).toBe(canonicalEvidenceFingerprint(b));
  });

  it('different evidence produces DIFFERENT fingerprints', () => {
    const base = makeEvidence('one');
    const other = makeEvidence('two');
    expect(canonicalEvidenceFingerprint(base)).not.toBe(canonicalEvidenceFingerprint(other));
    expect(evidenceFingerprint(base)).not.toBe(evidenceFingerprint(other));
  });

  it('is NOT the order-dependent reputationManifestHash (canonical vs per-request consistent)', () => {
    const alerts: RegistryManifestAlert[] = [
      { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'preinstall' },
    ];
    const deltas: never[] = [];
    const ev: ContentIntelEvidence = { risk: 'critical', manifestHash: reputationManifestHash(alerts, deltas), alerts, deltas };
    expect(evidenceFingerprint(ev)).not.toBe(ev.manifestHash);
    expect(evidenceFingerprint(ev).length).toBe(64);
    expect(ev.manifestHash.length).toBe(24);
  });

  it('decideCanonicalUpgrade tiebreak prefers observations carrying signals, then identity', () => {
    const plain = obs('x', {
      state: 'MALICIOUS',
      contributorHash: 'h1',
      risk: 'critical',
      evidence: makeEvidence('plain'),
      firstSeenAt: 100,
    });
    const withIdentityOnly = obs('x', {
      state: 'MALICIOUS',
      contributorHash: 'h2',
      risk: 'critical',
      evidence: makeEvidence('identity-only'),
      firstSeenAt: 200,
      identity: derivePackageIdentity({ ecosystem: 'npm', package: 'evil-pkg', version: '1.0.0' }),
    });
    const withSignals = obs('x', {
      state: 'MALICIOUS',
      contributorHash: 'h3',
      risk: 'critical',
      evidence: makeEvidence('signals'),
      firstSeenAt: 300,
      signals: ['network', 'download'],
    });
    const withSignalsAndIdentity = obs('x', {
      state: 'MALICIOUS',
      contributorHash: 'h4',
      risk: 'critical',
      evidence: makeEvidence('signals+identity'),
      firstSeenAt: 400,
      signals: ['network'],
      identity: derivePackageIdentity({ ecosystem: 'npm', package: 'evil-pkg', version: '1.0.0' }),
    });

    // Tiebreak precedence: signals+identity > signals-only > identity-only > none.
    const identOverPlain = decideCanonicalUpgrade(fakeRecord('KNOWN_SAFE'), [plain, withIdentityOnly]);
    if (!identOverPlain.upgrade) throw new Error('expected upgrade');
    expect(identOverPlain.evidence.alerts[0].message).toBe('identity-only');

    const signalsOverIdent = decideCanonicalUpgrade(fakeRecord('KNOWN_SAFE'), [withIdentityOnly, withSignals]);
    if (!signalsOverIdent.upgrade) throw new Error('expected upgrade');
    expect(signalsOverIdent.evidence.alerts[0].message).toBe('signals');

    const bothOverSignals = decideCanonicalUpgrade(fakeRecord('KNOWN_SAFE'), [withSignals, withSignalsAndIdentity]);
    if (!bothOverSignals.upgrade) throw new Error('expected upgrade');
    expect(bothOverSignals.evidence.alerts[0].message).toBe('signals+identity');
  });
});

describe('decideCanonicalUpgrade (pure aggregation policy)', () => {
  it('never upgrades a verified record', () => {
    expect(decideCanonicalUpgrade(fakeRecord('KNOWN_SAFE', true), [obs('x', { state: 'MALICIOUS', contributorHash: 'h1' })])).toEqual({
      upgrade: false,
      reason: 'verified-record',
    });
  });

  it('never upgrades a REVOKED record', () => {
    expect(decideCanonicalUpgrade(fakeRecord('REVOKED'), [obs('x', { state: 'MALICIOUS', contributorHash: 'h1' })])).toEqual({
      upgrade: false,
      reason: 'revoked-record',
    });
  });

  it('never upgrades an already-MALICIOUS canonical', () => {
    expect(
      decideCanonicalUpgrade(fakeRecord('MALICIOUS'), [
        obs('x', { state: 'MALICIOUS', contributorHash: 'h1' }),
        obs('x', { state: 'MALICIOUS', contributorHash: 'h2' }),
      ]),
    ).toEqual({ upgrade: false, reason: 'no-upgrade' });
  });

  it('requires at least MIN_CORROBORATION distinct contributors', () => {
    expect(MIN_CORROBORATION).toBe(2);
    const single = decideCanonicalUpgrade(fakeRecord('KNOWN_SAFE'), [obs('x', { state: 'MALICIOUS', contributorHash: 'h1' })]);
    expect(single).toEqual({ upgrade: false, reason: 'no-corroboration' });
  });

  it('upgrades when two DISTINCT contributors report the same decisive state', () => {
    const result = decideCanonicalUpgrade(
      fakeRecord('KNOWN_SAFE'),
      [
        obs('x', { state: 'MALICIOUS', contributorHash: 'h1', firstSeenAt: 100 }),
        obs('x', { state: 'MALICIOUS', contributorHash: 'h2', firstSeenAt: 200 }),
      ],
    );
    expect(result).toMatchObject({
      upgrade: true,
      state: 'MALICIOUS',
      distinctContributors: 2,
    });
    expect((result as { evidence: ContentIntelEvidence }).evidence).toBeTruthy();
  });

  it('treats the SAME contributor twice as a single independent source', () => {
    const result = decideCanonicalUpgrade(
      fakeRecord('KNOWN_SAFE'),
      [
        obs('x', { state: 'MALICIOUS', contributorHash: 'h1', firstSeenAt: 100 }),
        obs('x', { state: 'MALICIOUS', contributorHash: 'h1', firstSeenAt: 200 }),
      ],
    );
    expect(result).toEqual({ upgrade: false, reason: 'no-corroboration' });
  });

  it('does not let empty (signal-less) evidence corroborate', () => {
    const empty = makeEvidence();
    empty.alerts = [];
    empty.deltas = [];
    const result = decideCanonicalUpgrade(
      fakeRecord('KNOWN_SAFE'),
      [
        obs('x', { state: 'MALICIOUS', contributorHash: 'h1', evidence: empty }),
        obs('x', { state: 'MALICIOUS', contributorHash: 'h2', evidence: empty }),
      ],
    );
    expect(result).toEqual({ upgrade: false, reason: 'no-corroboration' });
  });

  it('never downgrades: lower/equal-rank observations alone do not move the canonical', () => {
    const downgradeOnly = decideCanonicalUpgrade(
      fakeRecord('MALICIOUS'),
      [
        obs('x', { state: 'KNOWN_SAFE', contributorHash: 'h1' }),
        obs('x', { state: 'KNOWN_SAFE', contributorHash: 'h2' }),
      ],
    );
    expect(downgradeOnly).toEqual({ upgrade: false, reason: 'no-upgrade' });

    const equalRank = decideCanonicalUpgrade(
      fakeRecord('SUSPICIOUS'),
      [
        obs('x', { state: 'SUSPICIOUS', contributorHash: 'h1' }),
        obs('x', { state: 'SUSPICIOUS', contributorHash: 'h2' }),
      ],
    );
    expect(equalRank).toEqual({ upgrade: false, reason: 'no-corroboration' });
  });

  it('picks the highest corroborated rank when multiple states are corroborated', () => {
    const result = decideCanonicalUpgrade(
      fakeRecord('UNKNOWN'),
      [
        obs('x', { state: 'SUSPICIOUS', contributorHash: 'h1' }),
        obs('x', { state: 'SUSPICIOUS', contributorHash: 'h2' }),
        obs('x', { state: 'MALICIOUS', contributorHash: 'h3' }),
        obs('x', { state: 'MALICIOUS', contributorHash: 'h4' }),
      ],
    );
    expect(result).toMatchObject({ upgrade: true, state: 'MALICIOUS', distinctContributors: 2 });
  });

  it('chooses the strongest evidence: max risk band, then max signal count, then earliest first-seen', () => {
    const weak = { ...makeEvidence('weak'), risk: 'low' as const, alerts: [makeEvidence('weak').alerts[0]] };
    const strong = { ...makeEvidence('strong'), risk: 'critical' as const, alerts: makeEvidence('strong').alerts };
    const result = decideCanonicalUpgrade(fakeRecord('KNOWN_SAFE'), [
      obs('x', { state: 'MALICIOUS', contributorHash: 'h1', risk: 'low', evidence: weak, firstSeenAt: 50 }),
      obs('x', { state: 'MALICIOUS', contributorHash: 'h2', risk: 'critical', evidence: strong, firstSeenAt: 900 }),
    ]);
    expect(result.upgrade).toBe(true);
    if (!result.upgrade) return;
    expect(result.evidence.risk).toBe('critical');
    expect(result.state).toBe('MALICIOUS');
  });

  it('is deterministic and never returns verified:true on an upgrade', () => {
    const observations = [
      obs('x', { state: 'MALICIOUS', contributorHash: 'h1' }),
      obs('x', { state: 'MALICIOUS', contributorHash: 'h2' }),
    ];
    const first = decideCanonicalUpgrade(fakeRecord('KNOWN_SAFE'), observations);
    const second = decideCanonicalUpgrade(fakeRecord('KNOWN_SAFE'), observations);
    expect(first).toEqual(second);
    expect(JSON.stringify(first)).not.toContain('"verified":true');
  });
});

describe('evidence pool store + migration (SQLite)', () => {
  beforeEach(() => {
    try {
      if (db) db.close();
    } catch {
      /* ignore */
    }
    try {
      fs.unlinkSync(TEST_DB_PATH);
    } catch {
      /* fresh start */
    }
    db = createSqliteDb();
    clearEvidencePool();
  });

  afterEach(() => {
    try {
      clearEvidencePool();
    } catch {
      /* ignore */
    }
    try {
      db.close();
    } catch {
      /* ignore */
    }
    try {
      fs.unlinkSync(TEST_DB_PATH);
    } catch {
      /* cleanup */
    }
  });

  it('round-trips an observation (memory + SQLite) and reports the dedupe key', () => {
    const contentId = 'sha512:' + 'a'.repeat(128);
    const fingerprint = evidenceFingerprint(makeEvidence());
    expect(hasEvidenceObservation(contentId, fingerprint, 'MALICIOUS')).toBe(false);

    addEvidenceObservation(contentId, obs(contentId, { evidenceFingerprint: fingerprint }));
    expect(hasEvidenceObservation(contentId, fingerprint, 'MALICIOUS')).toBe(true);

    const rows = getEvidenceObservations(contentId);
    expect(rows).toHaveLength(1);
    expect(rows[0].contributorHash).toMatch(/^[0-9a-f]{64}$/);
    expect(rows[0].evidence.alerts).toHaveLength(1);

    const persisted = db
      .prepare('SELECT count(*) as n FROM content_intel_evidence WHERE content_id = ?')
      .get(contentId) as { n: number };
    expect(persisted.n).toBe(1);
  });

  it('duplicate adds are no-ops (dedupe key is unique, count never bumps)', () => {
    const contentId = 'sha512:' + 'b'.repeat(128);
    const fingerprint = evidenceFingerprint(makeEvidence());
    addEvidenceObservation(contentId, obs(contentId, { evidenceFingerprint: fingerprint }));
    addEvidenceObservation(contentId, obs(contentId, { evidenceFingerprint: fingerprint }));
    expect(getEvidenceObservations(contentId)).toHaveLength(1);
    const row = db
      .prepare('SELECT count FROM content_intel_evidence WHERE content_id = ?')
      .get(contentId) as { count: number };
    expect(row.count).toBe(1);
  });

  it('distinct evidence for the same content produces distinct rows', () => {
    const contentId = 'sha512:' + 'c'.repeat(128);
    addEvidenceObservation(contentId, obs(contentId, { evidenceFingerprint: evidenceFingerprint(makeEvidence('one')) }));
    addEvidenceObservation(contentId, obs(contentId, { evidenceFingerprint: evidenceFingerprint(makeEvidence('two')) }));
    expect(getEvidenceObservations(contentId)).toHaveLength(2);
  });

  it('evicts oldest-first past MAX_OBSERVATIONS_PER_CONTENT to bound growth', () => {
    const contentId = 'sha512:' + 'd'.repeat(128);
    const cap = 256;
    for (let i = 0; i < cap + 5; i++) {
      addEvidenceObservation(
        contentId,
        obs(contentId, { evidenceFingerprint: `f${String(i).padStart(4, '0')}`, firstSeenAt: 1000 + i }),
      );
    }
    const rows = getEvidenceObservations(contentId);
    expect(rows).toHaveLength(cap);
    const oldestKept = Math.min(...rows.map((r) => r.firstSeenAt));
    expect(oldestKept).toBeGreaterThanOrEqual(1000 + 5);
  });

  it('migration seeds one observation per legacy unverified decisive record, idempotently', () => {
    const contentId = 'sha512:' + 'e'.repeat(128);
    const evidence = makeEvidence();
    db.prepare(
      'INSERT INTO content_intel (content_id, record_json, state, updated_at) VALUES (?, ?, ?, ?)',
    ).run(
      contentId,
      JSON.stringify({
        contentId,
        state: 'MALICIOUS',
        verified: false,
        evidence,
        scannerVersion: 'legacy',
        firstSeen: 1000,
      }),
      'MALICIOUS',
      1000,
    );

    runEvidencePoolMigration();
    const rows = getEvidenceObservations(contentId);
    expect(rows).toHaveLength(1);
    expect(rows[0].state).toBe('MALICIOUS');
    expect(rows[0].contributorHash).toBe(contributorHash(LEGACY_CONTRIBUTOR_PREFIX + contentId));

    const marker = db.prepare('SELECT ran_at FROM content_intel_evidence_migration WHERE id = 1').get() as
      | { ran_at: number }
      | undefined;
    expect(marker).toBeTruthy();

    runEvidencePoolMigration();
    expect(getEvidenceObservations(contentId)).toHaveLength(1);
  });

  it('migration ignores verified and non-decisive records', () => {
    db.prepare(
      'INSERT INTO content_intel (content_id, record_json, state, updated_at) VALUES (?, ?, ?, ?)',
    ).run(
      'sha512:' + 'f'.repeat(128),
      JSON.stringify({ contentId: 'sha512:' + 'f'.repeat(128), state: 'MALICIOUS', verified: true, evidence: makeEvidence() }),
      'MALICIOUS',
      1000,
    );
    runEvidencePoolMigration();
    expect(getEvidenceObservations('sha512:' + 'f'.repeat(128))).toHaveLength(0);
  });

  it('clearEvidencePool empties memory + SQLite and resets the migration marker', () => {
    const contentId = 'sha512:' + 'g'.repeat(128);
    addEvidenceObservation(contentId, obs(contentId, { evidenceFingerprint: evidenceFingerprint(makeEvidence()) }));
    runEvidencePoolMigration();
    clearEvidencePool();

    const empty = db.prepare('SELECT count(*) as n FROM content_intel_evidence').get() as { n: number };
    expect(empty.n).toBe(0);
    const marker = db.prepare('SELECT ran_at FROM content_intel_evidence_migration WHERE id = 1').get();
    expect(marker).toBeUndefined();

    addEvidenceObservation(contentId, obs(contentId, { evidenceFingerprint: evidenceFingerprint(makeEvidence()) }));
    expect(getEvidenceObservations(contentId)).toHaveLength(1);
  });

  it('decideCanonicalUpgrade rank ladder is KNOWN_SAFE < SUSPICIOUS < MALICIOUS', () => {
    expect(VERDICT_RANK.KNOWN_SAFE).toBeLessThan(VERDICT_RANK.SUSPICIOUS);
    expect(VERDICT_RANK.SUSPICIOUS).toBeLessThan(VERDICT_RANK.MALICIOUS);
  });

  it('round-trips signals + package identity through the N3.2 pool columns', () => {
    const contentId = 'sha512:' + 'h'.repeat(128);
    const identity = derivePackageIdentity({ ecosystem: 'npm', package: 'evil-pkg', version: '1.0.0', packageHash: 'pkg-hash' });
    addEvidenceObservation(
      contentId,
      obs(contentId, {
        evidenceFingerprint: evidenceFingerprint(makeEvidence()),
        signals: ['download', 'network', 'download'],
        identity,
      }),
    );

    const row = db
      .prepare('SELECT signals_json, ecosystem, package_name, package_version, package_hash, package_identity, package_identity_hash FROM content_intel_evidence WHERE content_id = ?')
      .get(contentId) as Record<string, unknown>;
    expect(JSON.parse(row.signals_json as string)).toEqual(['download', 'network']);
    expect(row.ecosystem).toBe('npm');
    expect(row.package_name).toBe('evil-pkg');
    expect(row.package_version).toBe('1.0.0');
    expect(row.package_hash).toBe('pkg-hash');
    expect(row.package_identity).toBe('npm/evil-pkg@1.0.0');
    expect(row.package_identity_hash).toBe(identity.packageIdentityHash);

    const obs1 = getEvidenceObservations(contentId)[0];
    expect(obs1.signals).toEqual(['download', 'network']);
    expect(obs1.identity?.packageIdentity).toBe('npm/evil-pkg@1.0.0');
    expect(obs1.identity?.packageIdentityHash).toBe(identity.packageIdentityHash);
  });

  it('derives ANY version into the identity index when version is absent', () => {
    const contentId = 'sha512:' + 'i'.repeat(128);
    const identity = derivePackageIdentity({ ecosystem: 'npm', package: 'evil-pkg' });
    expect(identity.packageIdentity).toBe('npm/evil-pkg@ANY');
    addEvidenceObservation(contentId, obs(contentId, { evidenceFingerprint: evidenceFingerprint(makeEvidence()), identity }));
    const row = db
      .prepare('SELECT package_identity, package_version FROM content_intel_evidence WHERE content_id = ?')
      .get(contentId) as { package_identity: string; package_version: string | null };
    expect(row.package_identity).toBe('npm/evil-pkg@ANY');
    expect(row.package_version).toBeNull();
  });

  it('queries observations by package identity hash across content ids', () => {
    const identity = derivePackageIdentity({ ecosystem: 'npm', package: 'evil-pkg', version: '1.0.0' });
    const contentA = 'sha512:' + 'j'.repeat(128);
    const contentB = 'sha512:' + 'k'.repeat(128);
    addEvidenceObservation(contentA, obs(contentA, { evidenceFingerprint: evidenceFingerprint(makeEvidence('a')), identity }));
    addEvidenceObservation(contentB, obs(contentB, { evidenceFingerprint: evidenceFingerprint(makeEvidence('b')), identity }));

    const byPkg = getObservationsByPackage(identity.packageIdentityHash);
    expect(byPkg).toHaveLength(2);
    expect(new Set(byPkg.map((o) => o.contentId))).toEqual(new Set([contentA, contentB]));
    expect(byPkg.every((o) => o.identity?.packageIdentityHash === identity.packageIdentityHash)).toBe(true);

    expect(getObservationsByPackage(derivePackageIdentity({ ecosystem: 'npm', package: 'other' }).packageIdentityHash)).toHaveLength(0);

    const identities = getPackageIdentitiesForContent(contentA);
    expect(identities).toHaveLength(1);
    expect(identities[0]).toMatchObject({
      packageIdentity: 'npm/evil-pkg@1.0.0',
      packageIdentityHash: identity.packageIdentityHash,
      ecosystem: 'npm',
      packageName: 'evil-pkg',
      packageVersion: '1.0.0',
    });
    expect(getPackageIdentitiesForContent('sha512:' + 'z'.repeat(128))).toHaveLength(0);
  });

  it('creates the package_identity_hash index on migration', () => {
    runEvidencePoolMigration();
    const idx = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_content_intel_evidence_pkg_identity_hash'")
      .get();
    expect(idx).toBeTruthy();
  });

  it('migration recomputes legacy order-dependent fingerprints to canonical, idempotently', () => {
    runEvidencePoolMigration();
    // Allow the recompute step to run again on the legacy rows below.
    db.prepare('DELETE FROM content_intel_evidence_recompute').run();

    const contentId = 'sha512:' + 'l'.repeat(128);
    const alerts: RegistryManifestAlert[] = [
      { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'preinstall', category: 'hooks' },
    ];
    const deltas: never[] = [];
    // Simulate a row persisted under the OLD order-DEPENDENT fingerprint.
    const legacyFingerprint = crypto
      .createHash('sha256')
      .update(JSON.stringify({ alerts, deltas }))
      .digest('hex');
    expect(legacyFingerprint).not.toBe(canonicalEvidenceFingerprint({ risk: 'critical', manifestHash: 'x', alerts, deltas }));

    db.prepare(
      `INSERT INTO content_intel_evidence
         (content_id, evidence_fingerprint, state, risk, scanner_version, contributor_hash, first_seen_at, count, evidence_json)
       VALUES (?, ?, 'MALICIOUS', 'critical', 'legacy', 'legacy-hash', 1000, 1, ?)`,
    ).run(contentId, legacyFingerprint, JSON.stringify({ risk: 'critical', manifestHash: 'x', alerts, deltas }));

    // Mark the legacy seeding as already-done so only the recompute step runs.
    db.prepare('INSERT OR REPLACE INTO content_intel_evidence_migration (id, ran_at) VALUES (1, 1)').run();

    runEvidencePoolMigration();

    const row = db
      .prepare('SELECT evidence_fingerprint FROM content_intel_evidence WHERE content_id = ?')
      .get(contentId) as { evidence_fingerprint: string };
    expect(row.evidence_fingerprint).toBe(canonicalEvidenceFingerprint({ risk: 'critical', manifestHash: 'x', alerts, deltas }));

    const marker = db.prepare('SELECT ran_at FROM content_intel_evidence_recompute WHERE id = 1').get() as
      | { ran_at: number }
      | undefined;
    expect(marker).toBeTruthy();

    // Idempotent: re-running leaves the fingerprint unchanged.
    runEvidencePoolMigration();
    const after = db
      .prepare('SELECT evidence_fingerprint FROM content_intel_evidence WHERE content_id = ?')
      .get(contentId) as { evidence_fingerprint: string };
    expect(after.evidence_fingerprint).toBe(row.evidence_fingerprint);
  });

  it('migration dedupes rows that collide on the canonical fingerprint (different key orders)', () => {
    runEvidencePoolMigration();
    // Allow the recompute step to run again on the legacy rows below.
    db.prepare('DELETE FROM content_intel_evidence_recompute').run();

    const contentId = 'sha512:' + 'm'.repeat(128);
    const alerts: RegistryManifestAlert[] = [
      { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'preinstall', category: 'hooks' },
    ];
    const deltas: never[] = [];
    const reordered = alerts.map(({ type, severity, riskLevel, category, message }) => ({ message, category, riskLevel, severity, type }));
    const orderDependent = (items: RegistryManifestAlert[]): string =>
      crypto.createHash('sha256').update(JSON.stringify({ alerts: items, deltas })).digest('hex');
    expect(orderDependent(alerts)).not.toBe(orderDependent(reordered));

    const insert = db.prepare(
      `INSERT INTO content_intel_evidence
         (content_id, evidence_fingerprint, state, risk, scanner_version, contributor_hash, first_seen_at, count, evidence_json)
       VALUES (?, ?, 'MALICIOUS', 'critical', 'legacy', ?, 1000, 1, ?)`,
    );
    insert.run(contentId, orderDependent(alerts), 'h1', JSON.stringify({ risk: 'critical', alerts, deltas }));
    insert.run(contentId, orderDependent(reordered), 'h2', JSON.stringify({ risk: 'critical', alerts: reordered, deltas }));

    db.prepare('INSERT OR REPLACE INTO content_intel_evidence_migration (id, ran_at) VALUES (1, 1)').run();
    runEvidencePoolMigration();

    const remaining = db
      .prepare('SELECT count(*) as n FROM content_intel_evidence WHERE content_id = ?')
      .get(contentId) as { n: number };
    expect(remaining.n).toBe(1);
  });
});
