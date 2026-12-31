/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import Database from 'better-sqlite3';
import { NextRequest } from 'next/server';
import { createApiToken, validateApiToken } from '../../lib/auth/api-tokens';
import {
  recordContentIntel,
  deriveContentId,
  clearContentIntelCache,
  CONTENT_INTEL_SCANNER_VERSION,
  type ContentIntelEvidence,
} from '../../lib/scanner/content_intel';
import { queryContentIntel } from '../../lib/scanner/content_intel_query';
import {
  clearContentIntelLookupTelemetry,
  recordLookupTelemetry,
  getContentIntelLookupSnapshot,
} from '../../lib/scanner/content_intel_lookup_telemetry';
import { POST } from '../../app/api/intelligence/query/route';

const KEY_HEX = 'b'.repeat(64);
const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-lookup-security.db');

const routeMocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  getEffectivePlan: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({
  getAuthUser: routeMocks.getAuthUser,
  getEffectivePlan: routeMocks.getEffectivePlan,
}));

// Wrap queryContentIntel so the route's gate-before-query ordering is observable.
vi.mock('@/lib/scanner/content_intel_query', async () => {
  const actual = await vi.importActual<typeof import('../../lib/scanner/content_intel_query')>(
    '../../lib/scanner/content_intel_query'
  );
  return { ...actual, queryContentIntel: vi.fn(actual.queryContentIntel) };
});

function createSqliteDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
  db.exec(`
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
  return db;
}

let db: Database.Database;

vi.mock('@/lib/local-db', async () => {
  const actual = await vi.importActual('@/lib/local-db');
  const origGetDb = (actual as { getDb: () => Database.Database }).getDb;
  return {
    ...(actual as object),
    getDb: () => db || origGetDb(),
  };
});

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

describe('POST /api/intelligence/query (adversarial security)', () => {
  let createdTokenIds: string[];

  beforeEach(() => {
    createdTokenIds = [];
    try {
      if (db) db.close();
    } catch {
      /* ignore */
    }
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', KEY_HEX);
    clearContentIntelCache();
    clearContentIntelLookupTelemetry();
    routeMocks.getAuthUser.mockReset().mockResolvedValue(null);
    routeMocks.getEffectivePlan.mockReset();
    vi.mocked(queryContentIntel).mockClear();
  });

  afterEach(() => {
    for (const id of createdTokenIds) revokeQuiet(id);
    vi.unstubAllEnvs();
    try {
      clearContentIntelCache();
    } catch { /* ignore */ }
    try {
      clearContentIntelLookupTelemetry();
    } catch { /* ignore */ }
    try { db.close(); } catch { /* ignore */ }
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* ignore */ }
  });

  function revokeQuiet(id: string): void {
    try {
      db.prepare('DELETE FROM api_tokens WHERE id = ?').run(id);
    } catch { /* ignore */ }
  }

  it('gherkin: "token inválido" — an invalid bearer token yields the exact 401 body', async () => {
    const res = await POST(makeRequest({ contentId: sriFromText('tok-invalido') }, 'sntl_garbage'));
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'Invalid or expired API token.' });
    expect(vi.mocked(queryContentIntel)).not.toHaveBeenCalled();
  });

  it('gherkin: "token inválido" — a 10,000-char token is rejected fast, never compared raw', async () => {
    const huge = `sntl_${'A'.repeat(9990)}`;
    const started = Date.now();
    const res = await POST(makeRequest({ contentId: sriFromText('huge-token') }, huge));
    expect(Date.now() - started).toBeLessThan(2000);
    expect(res.status).toBe(401);
  });

  it('gherkin: "login exitoso" — a valid token with a paid plan reaches the query', async () => {
    const id = deriveContentId(sriFromText('login-exitoso'))!;
    recordContentIntel({ contentId: id, state: 'MALICIOUS', evidence: evidence(), scannerVersion: CONTENT_INTEL_SCANNER_VERSION });
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const created = await createApiToken({ subjectId: 'paid-user' });
    createdTokenIds.push(created.id);

    const res = await POST(makeRequest({ contentId: sriFromText('login-exitoso') }, created.token));
    expect(res.status).toBe(200);
    expect(vi.mocked(queryContentIntel)).toHaveBeenCalledTimes(1);
  });

  it('the 403 license gate fires BEFORE queryContentIntel and records no telemetry', async () => {
    routeMocks.getEffectivePlan.mockResolvedValue(null);
    const created = await createApiToken({ subjectId: 'free-user' });
    createdTokenIds.push(created.id);

    const res = await POST(makeRequest({ contentId: sriFromText('gate-first') }, created.token));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'No active subscription. Choose a plan to continue.', code: 'NO_ACTIVE_SUBSCRIPTION' });
    expect(vi.mocked(queryContentIntel)).not.toHaveBeenCalled();
    expect(getContentIntelLookupSnapshot(30).queries).toBe(0);
  });

  it('a FREE browser session is license-gated: no plan → 403 (no premium bypass)', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'web-user' });
    routeMocks.getEffectivePlan.mockResolvedValue(null);

    const res = await POST(makeRequest({ contentId: sriFromText('session-bypass') }));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'No active subscription. Choose a plan to continue.', code: 'NO_ACTIVE_SUBSCRIPTION' });
    expect(vi.mocked(queryContentIntel)).not.toHaveBeenCalled();
  });

  it('a paid browser session reaches the query', async () => {
    const id = deriveContentId(sriFromText('session-paid'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: CONTENT_INTEL_SCANNER_VERSION });
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'web-user' });
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');

    const res = await POST(makeRequest({ contentId: sriFromText('session-paid') }));
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ found: true, verdict: 'KNOWN_SAFE' });
  });

  it('the hit response never includes evidence, alerts, deltas, or the full record — only counts', async () => {
    const id = deriveContentId(sriFromText('no-evidence-leak'))!;
    recordContentIntel({
      contentId: id,
      state: 'MALICIOUS',
      evidence: evidence({ risk: 'critical', alerts: [critAlert], deltas: [critAlert] }),
      scannerVersion: CONTENT_INTEL_SCANNER_VERSION,
    });
    routeMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const created = await createApiToken({ subjectId: 'paid-user' });
    createdTokenIds.push(created.id);

    const res = await POST(makeRequest({ contentId: sriFromText('no-evidence-leak') }, created.token));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toMatchObject({ found: true, verdict: 'MALICIOUS', alertCount: 1, deltaCount: 1 });
    expect(typeof body.critical).toBe('number');
    expect(body.evidence).toBeUndefined();
    expect(body.alerts).toBeUndefined();
    expect(body.deltas).toBeUndefined();
    expect(body.manifestHash).toBeUndefined();
    expect(body.record).toBeUndefined();
    expect(body.record_json).toBeUndefined();
  });

  it('a stored record tampered to flip the verdict (without re-signing) is rejected and purged', () => {
    const id = deriveContentId(sriFromText('tamper-flip'))!;
    recordContentIntel({
      contentId: id,
      state: 'MALICIOUS',
      evidence: evidence({ risk: 'critical', alerts: [critAlert] }),
      scannerVersion: CONTENT_INTEL_SCANNER_VERSION,
    });
    expect(queryContentIntel(id).verdict).toBe('MALICIOUS');

    const row = db.prepare('SELECT record_json FROM content_intel WHERE content_id = ?').get(id) as { record_json: string };
    const tampered = JSON.parse(row.record_json) as Record<string, unknown>;
    tampered.state = 'KNOWN_SAFE';

    clearContentIntelCache();
    db.prepare('INSERT INTO content_intel (content_id, record_json, state, updated_at) VALUES (?, ?, ?, ?)').run(
      id,
      JSON.stringify(tampered),
      String(tampered.state),
      Date.now()
    );

    const r = queryContentIntel(id);
    expect(r.found).toBe(false);
    expect(r.verdict).toBeUndefined();
    expect(r.state).toBeUndefined();
    const purged = db.prepare('SELECT content_id FROM content_intel WHERE content_id = ?').get(id);
    expect(purged).toBeUndefined();
  });

  it('a record inserted with a bogus signature is never served', () => {
    const id = deriveContentId(sriFromText('bogus-signature'))!;
    clearContentIntelCache();
    db.prepare('INSERT INTO content_intel (content_id, record_json, state, updated_at) VALUES (?, ?, ?, ?)').run(
      id,
      JSON.stringify({ contentId: id, state: 'MALICIOUS', signature: 'deadbeef', evidence: evidence(), scannerVersion: '3.0', verified: true }),
      'MALICIOUS',
      Date.now()
    );
    const r = queryContentIntel(id);
    expect(r.found).toBe(false);
  });
});

describe('validateApiToken expiry (ms-consistent, inclusive boundary)', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
  });

  afterEach(() => {
    try { db.close(); } catch { /* ignore */ }
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* ignore */ }
  });

  it('a token created with expiresInDays 0 (expires_at == now) is invalid', async () => {
    const created = await createApiToken({ subjectId: 'now-user', expiresInDays: 0 });
    expect(created.expiresAt).toBeLessThanOrEqual(Date.now());
    expect(await validateApiToken(created.token)).toBeNull();
  });

  it('a token whose expires_at is set to exactly Date.now() is rejected (inclusive boundary)', async () => {
    const created = await createApiToken({ subjectId: 'exact-now-user' });
    const now = Date.now();
    db.prepare('UPDATE api_tokens SET expires_at = ? WHERE id = ?').run(now, created.id);
    expect(await validateApiToken(created.token)).toBeNull();
  });

  it('a token in the future remains valid', async () => {
    const created = await createApiToken({ subjectId: 'future-user' });
    expect(await validateApiToken(created.token)).toMatchObject({ subjectId: 'future-user' });
  });
});

describe('lookup telemetry privacy and resilience', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
    clearContentIntelLookupTelemetry();
  });

  afterEach(() => {
    try { db.close(); } catch { /* ignore */ }
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* ignore */ }
  });

  it('never throws when the DB is closed/failing (best-effort telemetry)', () => {
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 3 });
    db.close();
    expect(() => recordLookupTelemetry({ found: false, usable: false, reason: 'revoked', latencyMs: 2 })).not.toThrow();
    expect(() => getContentIntelLookupSnapshot(30)).not.toThrow();
    const snap = getContentIntelLookupSnapshot(30);
    expect(snap.queries).toBeGreaterThanOrEqual(1);
    expect(snap.missesByReason.revoked).toBeGreaterThanOrEqual(1);
  });

  it('stores only aggregates — no contentId ever lands in the snapshot', () => {
    const secretId = `sha512:${'f'.repeat(128)}`;
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 1 });
    recordLookupTelemetry({ found: false, usable: false, reason: 'invalid', latencyMs: 2 });
    const snap = getContentIntelLookupSnapshot(30);
    const serialized = JSON.stringify(snap);
    expect(serialized).not.toContain(secretId);
    expect(serialized).not.toMatch(/content_id|contentId/);
    expect(snap.queries).toBe(2);
    expect(snap.usableHits).toBe(1);
  });

  it('persists only aggregate counters — no contentId ever lands in the stored stats_json', () => {
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 1 });
    recordLookupTelemetry({ found: false, usable: false, reason: 'invalid', latencyMs: 2 });
    getContentIntelLookupSnapshot(30);
    const rows = db.prepare('SELECT stats_json FROM intel_lookup_stats').all() as Array<{ stats_json: string }>;
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      const parsed = JSON.parse(row.stats_json) as Record<string, unknown>;
      expect(Object.keys(parsed).some((k) => /content/i.test(k))).toBe(false);
      expect(JSON.stringify(parsed)).not.toMatch(/content_id|contentId/);
    }
  });
});

describe('auth source guards (static)', () => {
  it('api-tokens.ts hashes before it reaches the store, never compares the raw token', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', '..', 'lib', 'auth', 'api-tokens.ts'), 'utf8');
    // The facade owns hashing/policy; the store only moves rows.
    expect(src).toMatch(/const\s+row\s*=\s*await\s+store\.findByHash\(\s*hashToken\(rawToken\)\s*\)/);
    expect(src).not.toMatch(/rawToken\s*===/);
    expect(src).not.toMatch(/===\s*rawToken/);
    expect(src).not.toMatch(/\.includes\(rawToken\)/);
  });

  it('api-token-store.ts binds only the digest in SQL: no raw token can reach the database', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', '..', 'lib', 'auth', 'api-token-store.ts'), 'utf8');

    // Every credential read is an equality filter on the sha256 column, bound as
    // a parameter — never interpolated, never compared to a raw value.
    expect(src).toMatch(/WHERE token_hash = \?/);
    expect(src).not.toMatch(/token_hash = \$\{/);
    expect(src).not.toMatch(/token_hash\s*=\s*['"`]/);
    // Both backends: SQLite (.get/.eq) and PostgREST (.eq).
    expect(src).toMatch(/\.get\(tokenHash\)/);
    expect(src).toMatch(/\.eq\('token_hash',\s*tokenHash\)/);

    // The raw token is never a column and never appears in the store at all.
    expect(src).not.toMatch(/\brawToken\b/);
    expect(src).not.toMatch(/\btokenHash:\s*[^,}]*token\b(?!_hash)/);

    const insertCols = src.match(/INSERT INTO api_tokens\s*\(([^)]*)\)/);
    expect(insertCols).toBeTruthy();
    expect(insertCols![1]).toContain('token_hash');
    expect(insertCols![1]).not.toMatch(/\btoken\b(?!_hash)/);
  });

  it('intelligence-auth.ts resolves callers via validateApiToken, with no raw comparison', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', '..', 'lib', 'auth', 'intelligence-auth.ts'), 'utf8');
    expect(src).toContain('validateApiToken(bearerToken)');
    const suspicious = src.split('\n').filter((line) => {
      if (line.includes('typeof bearerToken ===')) return false;
      if (line.includes('bearerToken.length')) return false;
      return /bearerToken.*(?:===|!==|==|!=)/.test(line);
    });
    expect(suspicious).toEqual([]);
  });

  it('the auth authority fails closed: a store outage is 503, never an authorization', () => {
    const authSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'lib', 'auth', 'intelligence-auth.ts'), 'utf8');
    // The safe wrapper must swallow the backend error and must not return a caller.
    expect(authSrc).toMatch(/export async function resolveIntelligenceCallerSafe/);
    expect(authSrc).toMatch(/status:\s*503/);
    expect(authSrc).toMatch(/status:\s*401/);

    // Every route that resolves a caller must use the safe wrapper, so no route
    // can accidentally treat an unreachable store as a 500 or as auth success.
    const routes = [
      ['app', 'api', 'intelligence', 'query', 'route.ts'],
      ['app', 'api', 'intelligence', 'match', 'route.ts'],
      ['app', 'api', 'intelligence', 'contribute', 'route.ts'],
      ['app', 'api', 'auth', 'usage', 'route.ts'],
      ['app', 'api', 'scan', 'remote', 'route.ts'],
      ['app', 'api', 'scan', 'repository', 'route.ts'],
      ['app', 'api', 'scan', 'repository', '[scanId]', 'route.ts'],
      ['app', 'api', 'scan', 'repository', '[scanId]', 'result', 'route.ts'],
    ];
    for (const parts of routes) {
      const routeSrc = fs.readFileSync(path.join(__dirname, '..', '..', ...parts), 'utf8');
      expect(routeSrc, parts.join('/')).toContain('resolveIntelligenceCallerSafe');
      expect(routeSrc, parts.join('/')).not.toMatch(/await resolveIntelligenceCaller\(/);
    }
  });

  it('the investigation ledger is awaited, not fire-and-forget', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', '..', 'app', 'api', 'investigation', 'query', 'route.ts'), 'utf8');
    expect(src).toMatch(/await loadOrCreateInvestigationSession\(/);
    expect(src).toMatch(/await saveInvestigationSession\(/);
    // No un-awaited call may remain.
    expect(src).not.toMatch(/(?<!await )\bloadOrCreateInvestigationSession\(/);
    expect(src).not.toMatch(/(?<!await )\bsaveInvestigationSession\(/);
  });

  it('route.ts enforces the token-mode gate before calling queryContentIntel', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', '..', 'app', 'api', 'intelligence', 'query', 'route.ts'), 'utf8');
    const gate = src.indexOf('assertLookupCapability(caller.subjectId, caller)');
    const query = src.indexOf('queryContentIntel(contentId, opts)');
    expect(gate).toBeGreaterThan(-1);
    expect(query).toBeGreaterThan(gate);
  });
});
