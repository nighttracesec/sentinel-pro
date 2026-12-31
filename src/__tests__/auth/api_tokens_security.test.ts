import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import { NextRequest } from 'next/server';
import {
  createApiToken,
  validateApiToken,
  revokeApiToken,
  listApiTokens,
  hashToken,
} from '../../lib/auth/api-tokens';
import { buildCapabilitiesEnvelope } from '../../lib/auth/capabilities';
import { getCapabilities } from '../../utils/planFeatures';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-api-tokens-security.db');

const SIX_CAPS = [
  'content_intel_lookup',
  'remote_scan',
  'oracle_integration',
  'offline_sync',
  'sbom',
  'ai_review',
] as const;

const mocks = vi.hoisted(() => ({
  getDb: vi.fn(),
  getEffectivePlan: vi.fn(),
  getAuthUser: vi.fn(),
  isAdmin: vi.fn(),
}));

vi.mock('@/lib/local-db', () => ({ getDb: mocks.getDb }));
vi.mock('@/lib/plan-gate', () => ({
  getEffectivePlan: mocks.getEffectivePlan,
  getAuthUser: mocks.getAuthUser,
}));
vi.mock('@/lib/admin', () => ({ isAdmin: mocks.isAdmin }));

import { GET as capabilitiesGET } from '@/app/api/auth/capabilities/route';
import { GET as adminGET, POST as adminPOST } from '@/app/api/admin/api-tokens/route';
import { DELETE as adminDELETE } from '@/app/api/admin/api-tokens/[id]/route';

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
  `);
  return db;
}

let db: Database.Database;

function makeAuthRequest(token: string | null): NextRequest {
  return new NextRequest('http://localhost/api/auth/capabilities', {
    headers: token === null ? {} : { authorization: token },
  });
}

function makeAdminRequest(method: string, body?: string): NextRequest {
  return new NextRequest('http://localhost/api/admin/api-tokens', {
    method,
    headers: {
      origin: 'http://localhost:3000',
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    body,
  });
}

async function jsonOf(res: Response): Promise<unknown> {
  return res.json();
}

describe('api-tokens adversarial (security)', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
    mocks.getDb.mockReturnValue(db);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    mocks.getEffectivePlan.mockReset();
    mocks.getAuthUser.mockReset();
    mocks.isAdmin.mockReset();
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* cleanup */ }
  });

  it('validate: empty / prefix-only / no-prefix / non-string inputs never throw and return null', async () => {
    for (const bad of ['', '   ', 'sntl_', 'sntl', 'Bearer xyz', 'not-a-sntl-token', 'a'.repeat(64), null as unknown as string, 123 as unknown as string, {} as unknown as string]) {
      await expect(validateApiToken(bad)).resolves.toBeNull();
    }
  });

  it('validate: a 10_000-char token does not crash and returns null', async () => {
    const huge = `sntl_${'A'.repeat(9995)}`;
    expect(huge.length).toBeGreaterThanOrEqual(10000);
    await expect(validateApiToken(huge)).resolves.toBeNull();
  });

  it('validate: token exactly at now is expired (boundary must be <=)', async () => {
    const fixed = 1_700_000_000_000;
    const spy = vi.spyOn(Date, 'now').mockReturnValue(fixed);
    try {
      const created = await createApiToken({ subjectId: 'exp-boundary' });
      db.prepare('UPDATE api_tokens SET expires_at = ? WHERE id = ?').run(fixed, created.id);
      expect(await validateApiToken(created.token)).toBeNull();
    } finally {
      spy.mockRestore();
    }
  });

  it('validate: token expired one ms in the past is rejected', async () => {
    const created = await createApiToken({ subjectId: 'exp-past' });
    db.prepare('UPDATE api_tokens SET expires_at = ? WHERE id = ?').run(Date.now() - 1, created.id);
    expect(await validateApiToken(created.token)).toBeNull();
  });

  it('validate: ms units are consistent — token with +1 day is NOT prematurely expired', async () => {
    const fixed = 1_700_000_000_000;
    const spy = vi.spyOn(Date, 'now').mockReturnValue(fixed);
    try {
      const created = await createApiToken({ subjectId: 'ms-units', expiresInDays: 1 });
      expect(created.expiresAt).toBe(fixed + 24 * 60 * 60 * 1000);
      expect(await validateApiToken(created.token)).not.toBeNull();
      expect((await validateApiToken(created.token))!.expiresAt).toBe(fixed + 24 * 60 * 60 * 1000);
    } finally {
      spy.mockRestore();
    }
  });

  it('revoke: token is invalid after revoke and the row is deleted from the DB', async () => {
    const created = await createApiToken({ subjectId: 'revoke-me' });
    await revokeApiToken(created.id);
    expect(await validateApiToken(created.token)).toBeNull();
    const row = db.prepare('SELECT id FROM api_tokens WHERE id = ?').get(created.id);
    expect(row).toBeUndefined();
  });

  it('list: serialized output never contains token_hash or the raw token', async () => {
    const a = await createApiToken({ subjectId: 'u-a' });
    const b = await createApiToken({ subjectId: 'u-b' });
    const serialized = JSON.stringify(await listApiTokens());
    expect(serialized).not.toContain(a.token);
    expect(serialized).not.toContain(b.token);
    expect(serialized).not.toContain(hashToken(a.token));
    expect(serialized).not.toContain(hashToken(b.token));
  });

  it('hash lookup, not string comparison: the raw token itself never appears in SQL', () => {
    // Policy + hashing live in api-tokens.ts; every SQL statement lives in
    // api-token-store.ts. Neither file may compare or interpolate a raw token.
    for (const file of ['api-tokens.ts', 'api-token-store.ts']) {
      const src = fs.readFileSync(path.join(__dirname, '..', '..', 'lib', 'auth', file), 'utf8');
      expect(src).not.toMatch(/\btoken\b\s*===/);
      expect(src).not.toMatch(/===?\s*\btoken\b/);
      expect(src).not.toMatch(/\.includes\(token\)/);
    }

    // The credential read is a bound sha256 equality filter in both backends.
    const storeSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'lib', 'auth', 'api-token-store.ts'), 'utf8');
    expect(storeSrc).toMatch(/WHERE token_hash = \?/);
    expect(storeSrc).toMatch(/\.eq\('token_hash',\s*tokenHash\)/);
    expect(storeSrc).not.toMatch(/\brawToken\b/);
  });
});

describe('capabilities envelope adversarial (security)', () => {
  const EXPIRES = 1_700_000_001_000;

  it('FREE / no-plan / empty -> all six false and zero limits', () => {
    for (const plan of ['FREE', 'free', '  free  ', null, undefined, '', 'unknown', 'HOBBY', 'TRIAL']) {
      const env = buildCapabilitiesEnvelope({ subjectId: 'u', plan, tokenExpiresAt: EXPIRES });
      expect(env.plan).toBe('FREE');
      for (const key of SIX_CAPS) expect(env.capabilities[key]).toBe(false);
      expect(env.limits).toEqual({ apiRequestsPerMonth: 0, pulsesPerMonth: 0, scanRunsPerMonth: 0, maxRepos: 0, retentionDays: 0 });
    }
  });

  it('hostile plan strings are never echoed into plan/planLabel or the serialized JSON', () => {
    const hostile = [
      'ENTERPRISE"}; alert(1); {"x":"',
      '<script>alert(1)</script>',
      'ENTERPRISE,\n"capabilities":true',
      '__proto__',
      'constructor',
      'FREE", "plan": "ENTERPRISE',
      'a\nb\tc',
    ];
    for (const plan of hostile) {
      const env = buildCapabilitiesEnvelope({ subjectId: 'u', plan, tokenExpiresAt: EXPIRES });
      expect(['FREE', 'ENTERPRISE']).toContain(env.plan);
      expect(env.plan).not.toBe(plan);
      expect(env.planLabel).not.toBe(plan);
      expect(env.capabilities.remote_scan).toBe(false);
      expect(env.capabilities.ai_review).toBe(false);
      const serialized = JSON.stringify(env);
      expect(serialized).not.toContain(plan);
    }
  });

  it('resolves PRO and PRO_QUANTUM capabilities correctly', () => {
    const pro = buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'PRO', tokenExpiresAt: EXPIRES });
    expect(pro.plan).toBe('PRO');
    expect(pro.limits.maxRepos).toBe(3);
    expect(pro.limits.retentionDays).toBe(30);

    const quantum = buildCapabilitiesEnvelope({ subjectId: 'u', plan: 'PRO_QUANTUM', tokenExpiresAt: EXPIRES });
    expect(quantum.plan).toBe('PRO_QUANTUM');
    for (const key of SIX_CAPS) expect(quantum.capabilities[key]).toBe(true);
    expect(quantum.limits.apiRequestsPerMonth).toBe(5000);
    expect(quantum.limits.maxRepos).toBe(10);
    expect(quantum.limits.retentionDays).toBe(90);
  });

  it('untrimmed plans fail closed (FREE), never leak paid caps', () => {
    // normalizePlan turns trailing/leading whitespace into '_', so the raw
    // string never grants privileges. Upstream (plan-gate normalizeTier) trims
    // before this layer, but the defensive behavior must stay fail-closed.
    for (const plan of ['ENTERPRISE ', ' ENTERPRISE', 'enterprise\n']) {
      const env = buildCapabilitiesEnvelope({ subjectId: 'u', plan, tokenExpiresAt: EXPIRES });
      expect(env.plan).toBe('FREE');
      expect(env.capabilities.remote_scan).toBe(false);
      expect(env.limits.maxRepos).toBe(0);
    }
  });

  it('envelope derives capabilities/limits from getCapabilities, not hardcoded', () => {
    for (const plan of ['FREE', 'ENTERPRISE', null, undefined]) {
      const caps = getCapabilities(plan);
      const env = buildCapabilitiesEnvelope({ subjectId: 'u', plan, tokenExpiresAt: EXPIRES });
      for (const key of SIX_CAPS) expect(env.capabilities[key]).toBe(caps.apiAccess === true);
      expect(env.limits).toEqual({
        apiRequestsPerMonth: caps.apiAccess === true ? caps.API_REQUESTS_PER_MONTH : 0,
        pulsesPerMonth: caps.apiAccess === true ? caps.API_REQUESTS_PER_MONTH : 0,
        scanRunsPerMonth: caps.SCAN_RUNS_PER_MONTH,
        maxRepos: caps.apiAccess === true ? caps.MAX_REPOS : 0,
        retentionDays: caps.apiAccess === true ? caps.RETENTION_DAYS : 0,
      });
    }
  });
});

describe('routes (security)', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
    mocks.getDb.mockReturnValue(db);
    mocks.getEffectivePlan.mockReset();
    mocks.getAuthUser.mockReset();
    mocks.isAdmin.mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    mocks.getEffectivePlan.mockReset();
    mocks.getAuthUser.mockReset();
    mocks.isAdmin.mockReset();
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* cleanup */ }
  });

  it('capabilities route is force-dynamic (never statically cached) and nodejs runtime', async () => {
    const mod = await import('@/app/api/auth/capabilities/route');
    expect(mod.dynamic).toBe('force-dynamic');
    expect(mod.runtime).toBe('nodejs');
  });

  it('capabilities: no Authorization header -> 401 with exact error', async () => {
    const res = await capabilitiesGET(makeAuthRequest(null));
    expect(res.status).toBe(401);
    expect(await jsonOf(res)).toEqual({ error: 'Invalid or expired API token.' });
  });

  it('capabilities: empty bearer / unknown token -> 401', async () => {
    const empty = await capabilitiesGET(makeAuthRequest('Bearer '));
    expect(empty.status).toBe(401);
    const unknown = await capabilitiesGET(makeAuthRequest('Bearer sntl_definitely-not-real'));
    expect(unknown.status).toBe(401);
  });

  it('capabilities: valid token but no plan (null) -> 200 FREE, all capabilities false (fail-closed)', async () => {
    mocks.getEffectivePlan.mockResolvedValue(null);
    const created = await createApiToken({ subjectId: 'free-user' });
    const res = await capabilitiesGET(makeAuthRequest(`Bearer ${created.token}`));
    expect(res.status).toBe(200);
    const body = (await jsonOf(res)) as Record<string, unknown>;
    expect(body.subjectId).toBe('free-user');
    expect(body.plan).toBe('FREE');
    const caps = body.capabilities as Record<string, boolean>;
    for (const key of SIX_CAPS) expect(caps[key]).toBe(false);
    expect(body.limits).toEqual({ apiRequestsPerMonth: 0, pulsesPerMonth: 0, scanRunsPerMonth: 0, maxRepos: 0, retentionDays: 0 });
  });

  it('capabilities: valid token + ENTERPRISE plan -> 200 with all six true and caps limits', async () => {
    mocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const created = await createApiToken({ subjectId: 'paid-user' });
    const res = await capabilitiesGET(makeAuthRequest(`Bearer ${created.token}`));
    expect(res.status).toBe(200);
    const body = (await jsonOf(res)) as Record<string, unknown>;
    const caps = body.capabilities as Record<string, boolean>;
    for (const key of SIX_CAPS) expect(caps[key]).toBe(true);
    expect(body.limits).toEqual({ apiRequestsPerMonth: 100000, pulsesPerMonth: 100000, scanRunsPerMonth: 2500, maxRepos: 9999, retentionDays: 365 });
  });

  it('capabilities: idempotent read — repeated calls keep returning 200 (no state change that breaks the token)', async () => {
    mocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const created = await createApiToken({ subjectId: 'idem-user' });
    for (let i = 0; i < 3; i++) {
      const res = await capabilitiesGET(makeAuthRequest(`Bearer ${created.token}`));
      expect(res.status).toBe(200);
    }
  });

  it('admin collection route: force-dynamic + nodejs runtime', async () => {
    const mod = await import('@/app/api/admin/api-tokens/route');
    expect(mod.dynamic).toBe('force-dynamic');
    expect(mod.runtime).toBe('nodejs');
  });

  it('admin collection: unauthenticated (getAuthUser null) -> 401 and no data', async () => {
    mocks.getAuthUser.mockResolvedValue(null);
    const list = await adminGET();
    expect(list.status).toBe(401);
    expect(await jsonOf(list)).toEqual({ error: 'Unauthorized.' });
    const created = await adminPOST(makeAdminRequest('POST', JSON.stringify({ subjectId: 'u' })));
    expect(created.status).toBe(401);
  });

  it('admin collection: authenticated but not admin -> 401', async () => {
    mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'plain-user' });
    mocks.isAdmin.mockReturnValue(false);
    const list = await adminGET();
    expect(list.status).toBe(401);
  });

  it('admin POST: returns raw token exactly once and stores only its sha256 hash', async () => {
    mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'admin-1' });
    mocks.isAdmin.mockReturnValue(true);
    const res = await adminPOST(makeAdminRequest('POST', JSON.stringify({ subjectId: 'target-user', label: 'cli', expiresInDays: 30 })));
    expect(res.status).toBe(201);
    const body = (await jsonOf(res)) as { token: string; id: string; expiresAt: number };
    expect(body.token).toMatch(/^sntl_[A-Za-z0-9_-]{43}$/);
    expect(body.expiresAt).toBeGreaterThan(Date.now());
    const row = db.prepare('SELECT token_hash FROM api_tokens WHERE id = ?').get(body.id) as { token_hash: string };
    expect(row.token_hash).toBe(hashToken(body.token));
    expect(row.token_hash).not.toBe(body.token);
    expect(body.expiresAt).toBeLessThanOrEqual(Date.now() + 30 * 24 * 60 * 60 * 1000);
  });

  it('admin POST: expiry clamping (negative -> 1 day min, huge -> 1095 days max)', async () => {
    mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'admin-1' });
    mocks.isAdmin.mockReturnValue(true);
    const min = (await jsonOf(await adminPOST(makeAdminRequest('POST', JSON.stringify({ subjectId: 'u', expiresInDays: -50 }))))) as { expiresAt: number };
    const max = (await jsonOf(await adminPOST(makeAdminRequest('POST', JSON.stringify({ subjectId: 'u', expiresInDays: 99999 }))))) as { expiresAt: number };
    const skew = 5000;
    expect(min.expiresAt).toBeGreaterThanOrEqual(Date.now() + 1 * 24 * 60 * 60 * 1000 - skew);
    expect(min.expiresAt).toBeLessThan(Date.now() + 2 * 24 * 60 * 60 * 1000);
    expect(max.expiresAt).toBeLessThanOrEqual(Date.now() + 1095 * 24 * 60 * 60 * 1000 + skew);
    expect(max.expiresAt).toBeGreaterThan(Date.now() + 365 * 24 * 60 * 60 * 1000);
  });

  it('admin GET list: never exposes token_hash or raw token in the response', async () => {
    mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'admin-1' });
    mocks.isAdmin.mockReturnValue(true);
    const created = await createApiToken({ subjectId: 'listed-user', label: 'l' });
    const res = await adminGET();
    expect(res.status).toBe(200);
    const body = (await jsonOf(res)) as { tokens: Array<Record<string, unknown>> };
    expect(body.tokens).toHaveLength(1);
    expect(body.tokens[0]).not.toHaveProperty('token_hash');
    expect(body.tokens[0]).not.toHaveProperty('token');
    const serialized = JSON.stringify(body);
    expect(serialized).not.toContain(created.token);
    expect(serialized).not.toContain(hashToken(created.token));
  });

  it('admin DELETE route: force-dynamic + nodejs runtime and gate is on the DELETE route itself', async () => {
    const mod = await import('@/app/api/admin/api-tokens/[id]/route');
    expect(mod.dynamic).toBe('force-dynamic');
    expect(mod.runtime).toBe('nodejs');
    const req = new NextRequest('http://localhost/api/admin/api-tokens/any-id', { method: 'DELETE', headers: { origin: 'http://localhost:3000' } });

    mocks.getAuthUser.mockResolvedValue(null);
    const unauth = await adminDELETE(req, { params: Promise.resolve({ id: 'any-id' }) });
    expect(unauth.status).toBe(401);

    mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'plain-user' });
    mocks.isAdmin.mockReturnValue(false);
    const nonAdmin = await adminDELETE(req, { params: Promise.resolve({ id: 'any-id' }) });
    expect(nonAdmin.status).toBe(401);
  });

  it('admin DELETE: admin revokes exactly the id, token becomes invalid, 204', async () => {
    mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'admin-1' });
    mocks.isAdmin.mockReturnValue(true);
    const a = await createApiToken({ subjectId: 'victim-1' });
    const b = await createApiToken({ subjectId: 'victim-2' });
    const req = new NextRequest(`http://localhost/api/admin/api-tokens/${a.id}`, { method: 'DELETE', headers: { origin: 'http://localhost:3000' } });
    const res = await adminDELETE(req, { params: Promise.resolve({ id: a.id }) });
    expect(res.status).toBe(204);
    expect(await validateApiToken(a.token)).toBeNull();
    expect(await validateApiToken(b.token)).not.toBeNull();
  });
});
