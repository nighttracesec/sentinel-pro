import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import Database from 'better-sqlite3';
import { NextRequest } from 'next/server';
import { createApiToken, revokeApiToken } from '../../lib/auth/api-tokens';
import { POST } from '../../app/api/intelligence/match/route';
import { resetMatchRateLimit, MATCH_RATE_LIMIT_PER_MIN } from '../../lib/scanner/content-intel-match-rate-limit';
import {
  clearContentIntelLookupTelemetry,
  getContentIntelLookupSnapshot,
} from '../../lib/scanner/content_intel_lookup_telemetry';
import { recordContentIntel, revokeContentIntel, clearContentIntelCache } from '../../lib/scanner/content_intel';
import { clearEvidencePool, addEvidenceObservation, contributorHash } from '../../lib/scanner/content_intel_evidence';
import { derivePackageIdentity } from '../../lib/scanner/signals';
import type { ContentIntelEvidence } from '../../lib/scanner/content_intel';

const KEY_HEX = 'b'.repeat(64);
const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-intel-match-route.db');

const routeMocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  getEffectivePlan: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({
  getAuthUser: routeMocks.getAuthUser,
  getEffectivePlan: routeMocks.getEffectivePlan,
}));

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
    CREATE TABLE IF NOT EXISTS api_tokens (
      id TEXT PRIMARY KEY,
      subject_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      label TEXT,
      scopes TEXT NOT NULL DEFAULT '["consumer"]',
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER
    );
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

function sriFromText(text: string): string {
  return `sha512-${crypto.createHash('sha512').update(text).digest('base64')}`;
}

function sha512(text: string): string {
  return 'sha512:' + crypto.createHash('sha512').update(text).digest('hex');
}

function makeEvidence(message = 'preinstall'): ContentIntelEvidence {
  return {
    risk: 'critical',
    manifestHash: 'hash-' + crypto.createHash('sha256').update(message).digest('hex'),
    alerts: [{ type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message }],
    deltas: [],
  };
}

function makeRequest(body: unknown, bearer?: string): NextRequest {
  return new NextRequest('http://localhost/api/intelligence/match', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: bearer ? { authorization: `Bearer ${bearer}` } : {},
  });
}

describe('POST /api/intelligence/match (route logic)', () => {
  let createdTokenIds: string[];

  beforeEach(() => {
    createdTokenIds = [];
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
    clearContentIntelLookupTelemetry();
    resetMatchRateLimit();
    routeMocks.getAuthUser.mockReset().mockResolvedValue(null);
    routeMocks.getEffectivePlan.mockReset();
  });

  afterEach(async () => {
    for (const id of createdTokenIds) await revokeApiToken(id);
    vi.unstubAllEnvs();
    clearContentIntelCache();
    clearEvidencePool();
    clearContentIntelLookupTelemetry();
    resetMatchRateLimit();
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

  async function token(subjectId = 'paid-user'): Promise<string> {
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const created = await createApiToken({ subjectId });
    createdTokenIds.push(created.id);
    return created.token;
  }

  it('401 with the exact body when there is no caller', async () => {
    const res = await POST(makeRequest({ contentId: sriFromText('unauth') }));
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'Invalid or expired API token.' });
  });

  it('401 for an invalid bearer token', async () => {
    const res = await POST(makeRequest({ contentId: sriFromText('bad') }, 'sntl_not-real'));
    expect(res.status).toBe(401);
  });

  it('403 for a token-mode caller whose plan lacks the capability', async () => {
    routeMocks.getEffectivePlan.mockResolvedValue(null);
    const created = await createApiToken({ subjectId: 'free-user' });
    createdTokenIds.push(created.id);
    const res = await POST(makeRequest({ contentId: sriFromText('free') }, created.token));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({
      error: 'No active subscription. Choose a plan to continue.',
      code: 'NO_ACTIVE_SUBSCRIPTION',
    });
    expect(getContentIntelLookupSnapshot(30).matches).toBe(0);
  });

  it('400 for a missing / malformed contentId', async () => {
    const t = await token();
    const missing = await POST(makeRequest({}, t));
    expect(missing.status).toBe(400);
    expect(await missing.json()).toEqual({ error: 'Missing contentId.' });

    const malformed = await POST(makeRequest({ contentId: 'not-an-sri' }, t));
    expect(malformed.status).toBe(400);
    expect(await malformed.json()).toEqual({ error: 'Malformed contentId.' });
  });

  it('400 for an invalid identity / invalid signals', async () => {
    const t = await token();
    const badIdentity = await POST(makeRequest({ contentId: sriFromText('x'), identity: { ecosystem: 'npm!' } }, t));
    expect(badIdentity.status).toBe(400);
    expect(await badIdentity.json()).toEqual({ error: 'Invalid identity.' });

    const badSignals = await POST(
      makeRequest({ contentId: sriFromText('x'), signals: ['not-a-real-signal'] }, t),
    );
    expect(badSignals.status).toBe(400);
    expect(await badSignals.json()).toEqual({ error: 'Invalid signals.' });
  });

  it('503 when content-intel is disabled on the server', async () => {
    const t = await token();
    vi.stubEnv('SENTINEL_CONTENT_INTEL', '0');
    const res = await POST(makeRequest({ contentId: sriFromText('disabled') }, t));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: 'Content-intel is disabled on this server.' });
  });

  it('429 after MATCH_RATE_LIMIT_PER_MIN requests in the window, with Retry-After', async () => {
    const t = await token();
    for (let i = 0; i < MATCH_RATE_LIMIT_PER_MIN; i++) {
      const res = await POST(makeRequest({ contentId: sriFromText('rate-' + i) }, t));
      expect(res.status).toBe(200);
    }
    const blocked = await POST(makeRequest({ contentId: sriFromText('blocked') }, t));
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get('retry-after')).toBe('60');
  });

  it('200 NO_MATCH for a fresh contentId, recording telemetry', async () => {
    const t = await token();
    const res = await POST(
      makeRequest({ contentId: sriFromText('fresh'), signals: ['install_script'] }, t),
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.state).toBe('NO_MATCH');
    expect(body.decisiveState).toBeNull();
    expect(body.contentIdLevel.found).toBe(false);
    expect(body.match.newBehaviorSignals).toEqual(['install_script']);

    const snap = getContentIntelLookupSnapshot(30);
    expect(snap.matches).toBe(1);
    expect(snap.matchesByState.NO_MATCH).toBe(1);
  });

  it('200 CORROBORATED with identityLevel + sharedEvidence when the pool corroborates', async () => {
    const contentId = sha512('evil-artifact');
    recordContentIntel({ contentId, state: 'MALICIOUS', verified: true, evidence: makeEvidence(), scannerVersion: '1.0.0' });
    const identity = { ecosystem: 'npm', package: 'evil-pkg', version: '1.2.4' };
    addEvidenceObservation(contentId, {
      evidenceFingerprint: 'fp-a',
      state: 'MALICIOUS',
      risk: 'critical',
      scannerVersion: '1.0.0',
      contributorHash: contributorHash('a'),
      firstSeenAt: Date.now() - 2000,
      count: 1,
      evidence: makeEvidence(),
      signals: ['install_script'],
      identity: derivePackageIdentity(identity),
    });
    addEvidenceObservation(contentId, {
      evidenceFingerprint: 'fp-b',
      state: 'MALICIOUS',
      risk: 'critical',
      scannerVersion: '1.0.0',
      contributorHash: contributorHash('b'),
      firstSeenAt: Date.now() - 1000,
      count: 1,
      evidence: makeEvidence(),
      signals: ['network'],
      identity: derivePackageIdentity(identity),
    });

    const t = await token();
    const res = await POST(
      makeRequest({ contentId: sriFromText('evil-artifact'), identity, signals: ['install_script', 'encoded_payload'] }, t),
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.state).toBe('MALICIOUS');
    expect(body.contentIdLevel.found).toBe(true);
    expect(body.contentIdLevel.verified).toBe(true);
    expect(body.contentIdLevel.signature).toMatch(/^[0-9a-f]{64}$/);
    expect(body.identityLevel).not.toBeNull();
    expect(body.identityLevel.identityKnown).toBe(true);
    expect(body.identityLevel.hasCurrentArtifact).toBe(true);
    expect(body.identityLevel.distinctContributors).toBe(2);
    expect(body.match.knownSignals).toEqual(['install_script', 'network']);
    expect(body.match.newBehaviorSignals).toEqual(['encoded_payload']);
    expect(body.match.sharedEvidence.corroborated).toBe(true);
    expect(body.match.sharedEvidence.decisiveState).toBe('MALICIOUS');

    const snap = getContentIntelLookupSnapshot(30);
    expect(snap.matches).toBe(1);
    expect(snap.matchesByState.MALICIOUS).toBe(1);
    expect(snap.newBehaviorMatches).toBe(1);
  });

  it('200 artifact mismatch: identity known, hasCurrentArtifact false → artifactMismatch telemetry', async () => {
    const contentId = sha512('new-artifact');
    const identity = { ecosystem: 'npm', package: 'evil-pkg', version: '1.2.4' };
    addEvidenceObservation('other-artifact', {
      evidenceFingerprint: 'fp-other',
      state: 'MALICIOUS',
      risk: 'critical',
      scannerVersion: '1.0.0',
      contributorHash: contributorHash('a'),
      firstSeenAt: Date.now() - 1000,
      count: 1,
      evidence: makeEvidence(),
      signals: ['install_script'],
      identity: derivePackageIdentity(identity),
    });

    const t = await token();
    const res = await POST(makeRequest({ contentId: sriFromText('new-artifact'), identity }, t));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.state).toBe('OBSERVED');
    expect(body.identityLevel).not.toBeNull();
    expect(body.identityLevel.identityKnown).toBe(true);
    expect(body.identityLevel.hasCurrentArtifact).toBe(false);

    const snap = getContentIntelLookupSnapshot(30);
    expect(snap.matches).toBe(1);
    expect(snap.artifactMismatchMatches).toBe(1);
  });

  it('a FREE signed-in session is license-gated from the match (no premium bypass)', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'web-user' });
    routeMocks.getEffectivePlan.mockResolvedValue(null);
    const res = await POST(makeRequest({ contentId: sriFromText('session') }));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({
      error: 'No active subscription. Choose a plan to continue.',
      code: 'NO_ACTIVE_SUBSCRIPTION',
    });
  });

  it('a paid signed-in session reaches the match', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'web-user' });
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const res = await POST(makeRequest({ contentId: sriFromText('session') }));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.state).toBe('NO_MATCH');
  });
});
