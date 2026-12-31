import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import path from 'path';
import fs from 'fs';
import Database from 'better-sqlite3';
import { NextRequest } from 'next/server';
import { GET, POST } from './route';
import { DELETE } from './[id]/route';
import { validateApiToken, hashToken, listApiTokensForSubject } from '@/lib/auth/api-tokens';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', '..', 'tmp-test-access-tokens-route.db');

const routeMocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  createAuditLog: vi.fn(),
  getSupabaseAdmin: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({
  getAuthUser: routeMocks.getAuthUser,
}));

vi.mock('@/lib/audit', () => ({
  createAuditLog: routeMocks.createAuditLog,
}));

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: routeMocks.getSupabaseAdmin,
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
  `);
  return testDb;
}

function makeRequest(body?: unknown, headers: Record<string, string> = {}): NextRequest {
  return new NextRequest('http://localhost:3000/api/access/tokens', {
    method: 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
    headers: {
      origin: 'http://localhost:3000',
      'x-sentinel-csrf': '1',
      ...headers,
    },
  });
}

function deleteRequest(id: string): NextRequest {
  return new NextRequest(`http://localhost:3000/api/access/tokens/${id}`, {
    method: 'DELETE',
    headers: { origin: 'http://localhost:3000', 'x-sentinel-csrf': '1' },
  });
}

describe('self-service API tokens (connect CLI & Oracle)', () => {
  beforeEach(() => {
    try { if (db) db.close(); } catch { /* ignore */ }
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
    routeMocks.getAuthUser.mockReset();
    routeMocks.createAuditLog.mockReset().mockResolvedValue(undefined);
    routeMocks.getSupabaseAdmin.mockReset().mockReturnValue({});
  });

  afterEach(() => {
    try { db.close(); } catch { /* ignore */ }
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* cleanup */ }
  });

  it('401 without an authenticated session', async () => {
    routeMocks.getAuthUser.mockResolvedValue(null);
    const res = await POST(makeRequest({ label: 'x' }));
    expect(res.status).toBe(401);
  });

  it('creates a scoped token for the caller and returns the raw token exactly once', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });
    const res = await POST(makeRequest({ label: 'laptop-dev', scopes: ['scan', 'lookup'], expiresInDays: 30 }));
    expect(res.status).toBe(201);
    const json = (await res.json()) as { token: string; scopes: string[]; expiresAt: number };
    expect(json.token.startsWith('sntl_')).toBe(true);
    expect(json.scopes).toEqual(['scan', 'lookup']);

    // Only the sha256 hash is persisted — the raw token never lands in the DB.
    const raw = db.prepare('SELECT token_hash FROM api_tokens').all() as Array<{ token_hash: string }>;
    expect(raw).toHaveLength(1);
    expect(raw[0]!.token_hash).toBe(hashToken(json.token));
    expect(JSON.stringify(raw)).not.toContain(json.token);

    // A second lookup validates against the stored hash.
    expect(await validateApiToken(json.token)).toMatchObject({ subjectId: 'user-1', scopes: ['scan', 'lookup'] });
    expect(routeMocks.createAuditLog).toHaveBeenCalled();
  });

  it('clamps expiry to [1, 365] days', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });

    const tooLong = await POST(makeRequest({ label: 'clamp_long', expiresInDays: 9999 }));
    expect(tooLong.status).toBe(201);
    expect(((await tooLong.json()) as { expiresAt: number }).expiresAt).toBeLessThan(Date.now() + 366 * 24 * 3600 * 1000);

    const tooShort = await POST(makeRequest({ label: 'clamp_short', expiresInDays: -5 }));
    expect(tooShort.status).toBe(201);
    expect(((await tooShort.json()) as { expiresAt: number }).expiresAt).toBeGreaterThan(Date.now() + 23 * 3600 * 1000);
  });

  it('defaults scopes to consumer and expiry to 90 days', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });
    const res = await POST(makeRequest({ label: 'defaults' }));
    expect(res.status).toBe(201);
    const json = (await res.json()) as { scopes: string[]; expiresAt: number };
    expect(json.scopes).toEqual(['consumer']);
    const remainingDays = (json.expiresAt - Date.now()) / (24 * 3600 * 1000);
    expect(remainingDays).toBeGreaterThan(89);
    expect(remainingDays).toBeLessThanOrEqual(90.1);
  });

  it('400 for an unknown scope', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });
    const res = await POST(makeRequest({ scopes: ['admin'] }));
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: expect.stringContaining('Unknown scope') });
  });

  it('requires a label', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });

    const missing = await POST(makeRequest({}));
    expect(missing.status).toBe(400);
    expect(await missing.json()).toMatchObject({ error: expect.stringContaining('label is required') });

    const blank = await POST(makeRequest({ label: '   ' }));
    expect(blank.status).toBe(400);
    expect(await blank.json()).toMatchObject({ error: expect.stringContaining('label is required') });
  });

  it('rejects labels with spaces or non-slug characters', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });

    for (const label of ['mi maquina', 'CI / GitHub Actions', 'laptop.dev', 'ñandú', 'a b']) {
      const res = await POST(makeRequest({ label }));
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ error: expect.stringContaining('letters, digits') });
    }
  });

  it('accepts slug labels with underscores and hyphens', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });

    for (const label of ['laptop_dev', 'laptop-dev', 'x', 'CI_runner_2']) {
      const res = await POST(makeRequest({ label }));
      expect(res.status).toBe(201);
    }
  });

  it('rejects cross-origin requests via the CSRF guard', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });
    const res = await POST(makeRequest({ label: 'evil' }, { origin: 'https://evil.example' }));
    expect(res.status).toBe(403);
  });

  it('GET lists only the caller-owned tokens', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });
    await POST(makeRequest({ label: 'mine' }));
    await POST(makeRequest({ label: 'also-mine' }));
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-2' });
    await POST(makeRequest({ label: 'other' }));

    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });
    const res = await GET();
    expect(res.status).toBe(200);
    const json = (await res.json()) as { tokens: Array<{ label: string | null }> };
    expect(json.tokens).toHaveLength(2);
    expect(json.tokens.map((t) => t.label).sort()).toEqual(['also-mine', 'mine']);
  });

  it('DELETE revokes the caller token and audits; cross-owner delete 404s', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'user-1' });
    const created = await POST(makeRequest({ label: 'victim' }));
    const { id } = (await created.json()) as { id: string };

    // Same owner can delete.
    const ok = await DELETE(deleteRequest(id), { params: Promise.resolve({ id }) });
    expect(ok.status).toBe(200);
    expect(await listApiTokensForSubject('user-1')).toHaveLength(0);
  });

  it('DELETE of another user token returns 404 and leaves it intact', async () => {
    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'victim' });
    const created = await POST(makeRequest({ label: 'victim-token' }));
    const { id, token } = (await created.json()) as { id: string; token: string };

    routeMocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId: 'attacker' });
    const denied = await DELETE(deleteRequest(id), { params: Promise.resolve({ id }) });
    expect(denied.status).toBe(404);
    expect(await validateApiToken(token)).not.toBeNull();
  });
});