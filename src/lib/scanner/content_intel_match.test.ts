import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import Database from 'better-sqlite3';
import {
  MIN_CORROBORATION,
  LEGACY_CONTRIBUTOR_PREFIX,
  evidenceFingerprint,
  contributorHash,
  clearEvidencePool,
  addEvidenceObservation,
  getEvidenceObservations,
  type EvidenceObservation,
} from './content_intel_evidence';
import {
  resolveMatchCore,
  computeMatch,
  corroboratedDecisiveState,
  isSyntheticLegacyContributor,
  type MatchCoreInput,
  type MatchState,
} from './content_intel_match';
import { queryContentIntel, type ContentIntelQueryResult } from './content_intel_query';
import { clearContentIntelCache, recordContentIntel, revokeContentIntel } from './content_intel';
import { derivePackageIdentity, type ContributionIdentity } from './signals';
import type { ContentIntelEvidence } from './content_intel';

const KEY_HEX = 'd'.repeat(64);
const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-content-intel-match.db');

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
    CREATE TABLE IF NOT EXISTS intel_lookup_stats (
      day TEXT PRIMARY KEY,
      stats_json TEXT NOT NULL
    );
  `);
  return testDb;
}

function makeEvidence(message = 'preinstall'): ContentIntelEvidence {
  return {
    risk: 'critical',
    manifestHash: 'hash-' + crypto.createHash('sha256').update(message).digest('hex'),
    alerts: [{ type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message }],
    deltas: [],
  };
}

function sriFromText(text: string): string {
  return `sha512-${crypto.createHash('sha512').update(text).digest('base64')}`;
}

function sha512(text: string): string {
  return 'sha512:' + crypto.createHash('sha512').update(text).digest('hex');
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

function queryResult(overrides: Partial<ContentIntelQueryResult> = {}): ContentIntelQueryResult {
  return { found: false, usable: false, contentId: sha512('q'), ...overrides };
}

function core(overrides: Partial<MatchCoreInput> = {}): MatchCoreInput {
  return {
    contentId: sha512('current'),
    contentIdLevel: queryResult(),
    contentObservations: [],
    identityObservations: [],
    requestIdentity: null,
    requestSignals: [],
    ...overrides,
  };
}

const npmEvil: ContributionIdentity = { ecosystem: 'npm', package: 'evil-pkg', version: '1.2.4' };

describe('N3.3 resolveMatchCore — state ladder (firewall list)', () => {
  it('NO_MATCH: sin canonical y sin observaciones en el pool', () => {
    const r = resolveMatchCore(core());
    expect(r.state).toBe('NO_MATCH');
    expect(r.decisiveState).toBeNull();
    expect(r.revoked).toBe(false);
    expect(r.contentIdLevel.found).toBe(false);
    expect(r.identityLevel).toBeNull();
    expect(r.match.sharedEvidence).toBeNull();
    expect(r.match.knownSignals).toEqual([]);
    expect(r.match.newBehaviorSignals).toEqual([]);
  });

  it('OBSERVED: canonical MALICIOUS sin corroboración no produce MALICIOUS', () => {
    const r = resolveMatchCore(
      core({
        contentIdLevel: queryResult({
          found: true,
          verified: false,
          usable: true,
          verdict: 'MALICIOUS',
          state: 'MALICIOUS',
          confidence: 0.9,
          signature: 'a'.repeat(64),
          historyLength: 3,
        }),
        contentObservations: [obs(sha512('current'))],
      }),
    );
    expect(r.state).toBe('OBSERVED');
    expect(r.decisiveState).toBe('MALICIOUS');
    expect(r.match.sharedEvidence).toMatchObject({ observations: 1, distinctContributors: 1, corroborated: false });
  });

  it('CORROBORATED: MALICIOUS con ≥ MIN_CORROBORATION contribuidores distintos produce CORROBORATED', () => {
    const cid = sha512('current');
    const r = resolveMatchCore(
      core({
        contentId: cid,
        contentObservations: [
          obs(cid, { contributorHash: contributorHash('a'), evidenceFingerprint: 'fp-a' }),
          obs(cid, { contributorHash: contributorHash('b'), evidenceFingerprint: 'fp-b' }),
        ],
      }),
    );
    expect(r.state).toBe('CORROBORATED');
    expect(r.decisiveState).toBe('MALICIOUS');
    expect(r.match.sharedEvidence).toMatchObject({ observations: 2, distinctContributors: 2, corroborated: true });
  });

  it('MALICIOUS: canonical MALICIOUS + corroboración MALICIOUS + no REVOKED', () => {
    const cid = sha512('current');
    const r = resolveMatchCore(
      core({
        contentId: cid,
        contentIdLevel: queryResult({
          found: true,
          verified: true,
          usable: true,
          verdict: 'MALICIOUS',
          state: 'MALICIOUS',
          confidence: 0.95,
          signature: 'b'.repeat(64),
        }),
        contentObservations: [
          obs(cid, { contributorHash: contributorHash('a'), evidenceFingerprint: 'fp-a' }),
          obs(cid, { contributorHash: contributorHash('b'), evidenceFingerprint: 'fp-b' }),
        ],
      }),
    );
    expect(r.state).toBe('MALICIOUS');
    expect(r.decisiveState).toBe('MALICIOUS');
    expect(r.revoked).toBe(false);
  });

  it('REVOKED: canonical REVOKED nunca produce MALICIOUS aunque el pool corrobore', () => {
    const cid = sha512('current');
    const r = resolveMatchCore(
      core({
        contentId: cid,
        contentIdLevel: queryResult({
          found: true,
          verified: false,
          usable: false,
          reason: 'revoked',
        }),
        contentObservations: [
          obs(cid, { contributorHash: contributorHash('a'), evidenceFingerprint: 'fp-a' }),
          obs(cid, { contributorHash: contributorHash('b'), evidenceFingerprint: 'fp-b' }),
        ],
      }),
    );
    expect(r.revoked).toBe(true);
    expect(r.state).not.toBe('MALICIOUS');
    expect(r.state).toBe('CORROBORATED');
    expect(r.decisiveState).toBe('MALICIOUS');
  });

  it('CORROBORATED + SUSPICIOUS: decisiveState SUSPICIOUS, nunca MALICIOUS sin canonical MALICIOUS', () => {
    const cid = sha512('current');
    const r = resolveMatchCore(
      core({
        contentId: cid,
        contentIdLevel: queryResult({
          found: true,
          verified: true,
          usable: true,
          verdict: 'SUSPICIOUS',
          state: 'SUSPICIOUS',
          confidence: 0.62,
          signature: 'c'.repeat(64),
        }),
        contentObservations: [
          obs(cid, {
            state: 'SUSPICIOUS',
            risk: 'high',
            contributorHash: contributorHash('a'),
            evidenceFingerprint: 'fp-a',
          }),
          obs(cid, {
            state: 'SUSPICIOUS',
            risk: 'high',
            contributorHash: contributorHash('b'),
            evidenceFingerprint: 'fp-b',
          }),
        ],
      }),
    );
    expect(r.state).toBe('CORROBORATED');
    expect(r.decisiveState).toBe('SUSPICIOUS');
    expect(r.state).not.toBe('MALICIOUS');
  });

  it('OBSERVED vía identity: contentId desconocido pero identity conocida en el pool', () => {
    const current = sha512('unknown-current');
    const r = resolveMatchCore(
      core({
        contentId: current,
        identityObservations: [
          obs('other-artifact', {
            identity: derivePackageIdentity(npmEvil),
            signals: ['install_script'],
          }),
        ],
        requestIdentity: npmEvil,
      }),
    );
    expect(r.state).toBe('OBSERVED');
    expect(r.identityLevel).not.toBeNull();
    expect(r.identityLevel!.identityKnown).toBe(true);
    expect(r.identityLevel!.observations).toBe(1);
    expect(r.identityLevel!.hasCurrentArtifact).toBe(false);
    expect(r.identityLevel!.knownSignals).toEqual(['install_script']);
    expect(r.identityLevel!.packageIdentity).toBe('npm/evil-pkg@1.2.4');
  });

  it('identity desconocida: identityLevel presente con identityKnown:false', () => {
    const r = resolveMatchCore(
      core({
        requestIdentity: { ecosystem: 'npm', package: 'brand-new', version: '0.0.1' },
      }),
    );
    expect(r.identityLevel).not.toBeNull();
    expect(r.identityLevel!.identityKnown).toBe(false);
    expect(r.identityLevel!.observations).toBe(0);
    expect(r.identityLevel!.hasCurrentArtifact).toBe(false);
    expect(r.state).toBe('NO_MATCH');
  });

  it('hasCurrentArtifact: el contentId del request ya está en el pool para la identity', () => {
    const current = sha512('seen-before');
    const r = resolveMatchCore(
      core({
        contentId: current,
        identityObservations: [
          obs(current, { identity: derivePackageIdentity(npmEvil) }),
          obs('other-artifact', { identity: derivePackageIdentity(npmEvil) }),
        ],
        requestIdentity: npmEvil,
      }),
    );
    expect(r.identityLevel!.hasCurrentArtifact).toBe(true);
    expect(r.identityLevel!.artifacts).toBe(2);
  });

  it('packageHash desajustado: identity conocida pero hasCurrentArtifact:false', () => {
    const current = sha512('current-hash');
    const r = resolveMatchCore(
      core({
        contentId: current,
        identityObservations: [
          obs('other-artifact', {
            identity: derivePackageIdentity({
              ecosystem: 'npm',
              package: 'evil-pkg',
              version: '1.2.4',
              packageHash: 'sha512:other',
            }),
          }),
        ],
        requestIdentity: { ...npmEvil, packageHash: 'sha512:current' },
      }),
    );
    expect(r.identityLevel!.identityKnown).toBe(true);
    expect(r.identityLevel!.hasCurrentArtifact).toBe(false);
  });

  it('KNOWN_SAFE verificado por SRI: OBSERVED con decisiveState KNOWN_SAFE y usable:true', () => {
    const r = resolveMatchCore(
      core({
        contentIdLevel: queryResult({
          found: true,
          verified: true,
          usable: true,
          verdict: 'KNOWN_SAFE',
          state: 'KNOWN_SAFE',
          confidence: 0.99,
          signature: 'd'.repeat(64),
        }),
      }),
    );
    expect(r.state).toBe('OBSERVED');
    expect(r.decisiveState).toBe('KNOWN_SAFE');
    expect(r.contentIdLevel.usable).toBe(true);
    expect(r.match.sharedEvidence).toBeNull();
  });

  it('canonical no usable (ttl_expired): no fast-path, OBSERVED con verdict', () => {
    const r = resolveMatchCore(
      core({
        contentIdLevel: queryResult({
          found: true,
          verified: true,
          usable: false,
          reason: 'ttl_expired',
          verdict: 'MALICIOUS',
          state: 'MALICIOUS',
          confidence: 0.9,
          signature: 'e'.repeat(64),
        }),
      }),
    );
    expect(r.contentIdLevel.usable).toBe(false);
    expect(r.state).toBe('OBSERVED');
    expect(r.decisiveState).toBe('MALICIOUS');
  });

  it('knownSignals / newBehaviorSignals: la unión del pool vs el request', () => {
    const cid = sha512('current');
    const r = resolveMatchCore(
      core({
        contentId: cid,
        contentObservations: [
          obs(cid, { signals: ['install_script', 'network'] }),
          obs('other', { signals: ['credential_access'] }),
        ],
        requestSignals: ['install_script', 'encoded_payload'],
      }),
    );
    expect(r.match.knownSignals).toEqual(['credential_access', 'install_script', 'network']);
    expect(r.match.newBehaviorSignals).toEqual(['encoded_payload']);
  });

  it('sharedEvidence nunca contiene contentIds ni contributorHashes ajenos', () => {
    const cid = sha512('current');
    const r = resolveMatchCore(
      core({
        contentId: cid,
        contentObservations: [
          obs(cid, { contributorHash: contributorHash('a'), evidenceFingerprint: 'fp-a' }),
          obs('victim-content', { contributorHash: contributorHash('b'), evidenceFingerprint: 'fp-b' }),
        ],
      }),
    );
    const ev = r.match.sharedEvidence!;
    const json = JSON.stringify(ev);
    expect(json).not.toContain('victim-content');
    expect(json).not.toContain(contributorHash('a'));
    expect(json).not.toContain(contributorHash('b'));
    expect(ev).toMatchObject({ observations: 2, distinctContributors: 2, artifacts: 2, decisiveState: 'MALICIOUS' });
  });

  it('dedupe: la misma observación en contentObservations e identityObservations cuenta una vez', () => {
    const cid = sha512('current');
    const same = obs(cid, { identity: derivePackageIdentity(npmEvil), evidenceFingerprint: 'fp-same' });
    const r = resolveMatchCore(
      core({
        contentId: cid,
        contentObservations: [same],
        identityObservations: [same],
        requestIdentity: npmEvil,
      }),
    );
    expect(r.match.sharedEvidence).toMatchObject({ observations: 1, distinctContributors: 1 });
  });

  it('corroboratedDecisiveState excluye contribuidores synthetic de migración', () => {
    const cid = sha512('legacy');
    const synthetic = obs(cid, { contributorHash: contributorHash(LEGACY_CONTRIBUTOR_PREFIX + cid) });
    expect(isSyntheticLegacyContributor(synthetic)).toBe(true);
    expect(corroboratedDecisiveState([synthetic])).toBeNull();
    const real = obs(cid, { contributorHash: contributorHash('real'), evidenceFingerprint: 'fp-real' });
    expect(corroboratedDecisiveState([synthetic, real])).toBeNull();
    expect(corroboratedDecisiveState([synthetic, real, obs(cid, { contributorHash: contributorHash('real2'), evidenceFingerprint: 'fp-r2' })])).toBe('MALICIOUS');
  });

  it('MIN_CORROBORATION se respeta (2 distinctos, no 1)', () => {
    const cid = sha512('current');
    const one = resolveMatchCore(
      core({
        contentId: cid,
        contentObservations: [obs(cid, { contributorHash: contributorHash('a') })],
      }),
    );
    expect(one.state).toBe('OBSERVED');
    expect(one.match.sharedEvidence!.corroborated).toBe(false);
  });
});

describe('N3.3 computeMatch — facade read-only sobre canonical + pool', () => {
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
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', KEY_HEX);
    clearContentIntelCache();
    clearEvidencePool();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    clearContentIntelCache();
    clearEvidencePool();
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

  function seedObservation(contentId: string, o: Partial<EvidenceObservation>, identity?: ContributionIdentity) {
    addEvidenceObservation(contentId, {
      evidenceFingerprint: o.evidenceFingerprint ?? evidenceFingerprint(makeEvidence()),
      state: o.state ?? 'MALICIOUS',
      risk: o.risk ?? 'critical',
      scannerVersion: o.scannerVersion ?? '1.0.0',
      contributorHash: o.contributorHash ?? contributorHash('scanner-a'),
      firstSeenAt: o.firstSeenAt ?? 1000,
      count: o.count ?? 1,
      evidence: o.evidence ?? makeEvidence(),
      signals: o.signals,
      identity: identity ? derivePackageIdentity(identity) : o.identity,
    });
  }

  it('contentId desconocido + sin pool → NO_MATCH', () => {
    const r = computeMatch({ contentId: sriFromText('fresh') });
    expect(r.state).toBe('NO_MATCH');
    expect(r.contentIdLevel.found).toBe(false);
    expect(r.match.sharedEvidence).toBeNull();
  });

  it('contentId en canonical + pool con identity → CORROBORATED con identityLevel', () => {
    const contentId = sha512('evil-artifact');
    recordContentIntel({ contentId, state: 'MALICIOUS', verified: true, evidence: makeEvidence(), scannerVersion: '1.0.0' });
    seedObservation(contentId, { contributorHash: contributorHash('a'), signals: ['install_script'], evidenceFingerprint: 'fp-a' }, npmEvil);
    seedObservation(contentId, { contributorHash: contributorHash('b'), signals: ['network'], evidenceFingerprint: 'fp-b' }, npmEvil);

    const r = computeMatch({ contentId, identity: npmEvil, signals: ['install_script', 'encoded_payload'] });
    expect(r.state).toBe('MALICIOUS');
    expect(r.contentIdLevel.found).toBe(true);
    expect(r.contentIdLevel.verified).toBe(true);
    expect(r.identityLevel!.identityKnown).toBe(true);
    expect(r.identityLevel!.hasCurrentArtifact).toBe(true);
    expect(r.identityLevel!.knownSignals).toEqual(['install_script', 'network']);
    expect(r.match.knownSignals).toEqual(['install_script', 'network']);
    expect(r.match.newBehaviorSignals).toEqual(['encoded_payload']);
    expect(r.match.sharedEvidence!.corroborated).toBe(true);
  });

  it('contentId con canonical REVOKED → revoked:true y nunca MALICIOUS (fail-closed client)', () => {
    const contentId = sha512('depublished');
    recordContentIntel({ contentId, state: 'MALICIOUS', verified: false, evidence: makeEvidence(), scannerVersion: '1.0.0' });
    revokeContentIntel(contentId);
    seedObservation(contentId, { contributorHash: contributorHash('a'), evidenceFingerprint: 'fp-a' }, npmEvil);
    seedObservation(contentId, { contributorHash: contributorHash('b'), evidenceFingerprint: 'fp-b' }, npmEvil);

    const r = computeMatch({ contentId });
    expect(r.revoked).toBe(true);
    expect(r.state).not.toBe('MALICIOUS');
    expect(r.contentIdLevel.reason).toBe('revoked');
  });

  it('read-only: el match no muta el pool ni los records', () => {
    const contentId = sha512('ro-check');
    const beforeCanonical = queryContentIntel(contentId);
    const beforePool = getEvidenceObservations(contentId);
    computeMatch({ contentId, identity: npmEvil });
    expect(queryContentIntel(contentId)).toEqual(beforeCanonical);
    expect(getEvidenceObservations(contentId)).toEqual(beforePool);
  });
});
