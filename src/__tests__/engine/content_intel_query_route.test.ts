/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import Database from 'better-sqlite3';
import { NextRequest } from 'next/server';
import {
  recordContentIntel,
  deriveContentId,
  clearContentIntelCache,
  CONTENT_INTEL_SCANNER_VERSION,
  type ContentIntelEvidence,
} from '../../lib/scanner/content_intel';
import { queryContentIntel } from '../../lib/scanner/content_intel_query';
import { createApiToken, revokeApiToken } from '../../lib/auth/api-tokens';
import {
  clearContentIntelLookupTelemetry,
  getContentIntelLookupSnapshot,
} from '../../lib/scanner/content_intel_lookup_telemetry';
import { POST } from '../../app/api/intelligence/query/route';

const KEY_HEX = 'a'.repeat(64);
const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-intel-query-route.db');

const routeMocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  getEffectivePlan: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({
  getAuthUser: routeMocks.getAuthUser,
  getEffectivePlan: routeMocks.getEffectivePlan,
}));

// Isolate this suite's SQLite writes to its own file. The full vitest run shares
// the real ~/.sentinel/web.db across parallel workers; without isolation the
// content_intel / intel_lookup_stats rows recorded here race with other files'
// snapshots over the same file (see content_intel_telemetry.test.ts).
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
    CREATE TABLE IF NOT EXISTS content_intel_stats (
      day TEXT PRIMARY KEY,
      stats_json TEXT NOT NULL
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

function evidence(overrides: Partial<ContentIntelEvidence> = {}): ContentIntelEvidence {
  return { risk: 'low', manifestHash: 'hash123', alerts: [], deltas: [], ...overrides };
}

const critAlert = { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'preinstall' } as any;

function makeRequest(body: unknown, bearer?: string): NextRequest {
  return new NextRequest('http://localhost/api/intelligence/query', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: bearer ? { authorization: `Bearer ${bearer}` } : {},
  });
}

function p95(values: number[]): number {
  const sorted = values.slice().sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(0.95 * sorted.length) - 1);
  return sorted[idx];
}

describe('POST /api/intelligence/query (route logic)', () => {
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
    clearContentIntelLookupTelemetry();
    routeMocks.getAuthUser.mockReset().mockResolvedValue(null);
    routeMocks.getEffectivePlan.mockReset();
  });

  afterEach(async () => {
    for (const id of createdTokenIds) await revokeApiToken(id);
    vi.unstubAllEnvs();
    clearContentIntelCache();
    clearContentIntelLookupTelemetry();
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

  it('401 with the exact body when there is no caller', async () => {
    const res = await POST(makeRequest({ contentId: sriFromText('unauth') }));
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'Invalid or expired API token.' });
  });

  it('401 for an invalid bearer token', async () => {
    const res = await POST(makeRequest({ contentId: sriFromText('bad-token') }, 'sntl_not-a-real-token'));
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'Invalid or expired API token.' });
  });

  it('401 for an expired bearer token', async () => {
    const created = await createApiToken({ subjectId: 'expired', expiresInDays: -1 });
    createdTokenIds.push(created.id);
    const res = await POST(makeRequest({ contentId: sriFromText('expired-token') }, created.token));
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
    expect(getContentIntelLookupSnapshot(30).queries).toBe(0);
  });

  it('token-mode caller with a paid plan reaches queryContentIntel', async () => {
    const id = deriveContentId(sriFromText('paid-lookup'))!;
    recordContentIntel({ contentId: id, state: 'MALICIOUS', evidence: evidence({ risk: 'critical', alerts: [critAlert] }), scannerVersion: CONTENT_INTEL_SCANNER_VERSION });
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const created = await createApiToken({ subjectId: 'paid-user' });
    createdTokenIds.push(created.id);

    const res = await POST(makeRequest({ contentId: sriFromText('paid-lookup') }, created.token));
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.found).toBe(true);
    expect(json.verdict).toBe('MALICIOUS');
    expect(json.signature).toMatch(/^[0-9a-f]{64}$/);
    expect(getContentIntelLookupSnapshot(30).queries).toBe(1);
  });

  it('a FREE signed-in session is license-gated from the query (no premium bypass)', async () => {
    const id = deriveContentId(sriFromText('session-lookup'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: CONTENT_INTEL_SCANNER_VERSION });
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'web-user' });
    routeMocks.getEffectivePlan.mockResolvedValue(null);

    const res = await POST(makeRequest({ contentId: sriFromText('session-lookup') }));
    expect(res.status).toBe(403);
  });

  it('a paid signed-in session reaches the query', async () => {
    const id = deriveContentId(sriFromText('session-lookup'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: CONTENT_INTEL_SCANNER_VERSION });
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'web-user' });
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');

    const res = await POST(makeRequest({ contentId: sriFromText('session-lookup') }));
    expect(res.status).toBe(200);
    const json = await res.json();
    expect(json.found).toBe(true);
    expect(json.verdict).toBe('KNOWN_SAFE');
  });

  it('400 for a missing contentId', async () => {
    const created = await createApiToken({ subjectId: 'paid-user' });
    createdTokenIds.push(created.id);
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');

    const missing = await POST(makeRequest({}, created.token));
    expect(missing.status).toBe(400);
    expect(await missing.json()).toEqual({ error: 'Missing contentId.' });
  });

  it('400 for a malformed contentId', async () => {
    const created = await createApiToken({ subjectId: 'paid-user' });
    createdTokenIds.push(created.id);
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');

    const malformed = await POST(makeRequest({ contentId: 'not-an-sri' }, created.token));
    expect(malformed.status).toBe(400);
    expect(await malformed.json()).toEqual({ error: 'Malformed contentId.' });
  });

  it('503 when content-intel is disabled on the server', async () => {
    const created = await createApiToken({ subjectId: 'paid-user' });
    createdTokenIds.push(created.id);
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    vi.stubEnv('SENTINEL_CONTENT_INTEL', '0');

    const res = await POST(makeRequest({ contentId: sriFromText('disabled') }, created.token));
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: 'Content-intel is disabled on this server.' });
  });

  it('perf smoke: 200 queries on a seeded record stay fast (p95 < 250ms)', () => {
    const id = deriveContentId(sriFromText('perf-smoke'))!;
    recordContentIntel({ contentId: id, state: 'SUSPICIOUS', evidence: evidence({ risk: 'high', alerts: [critAlert] }), scannerVersion: CONTENT_INTEL_SCANNER_VERSION });

    const latencies: number[] = [];
    for (let i = 0; i < 200; i++) {
      const start = performance.now();
      const r = queryContentIntel(id);
      latencies.push(performance.now() - start);
      expect(r.found).toBe(true);
    }
    expect(p95(latencies)).toBeLessThan(250);
  });
});
