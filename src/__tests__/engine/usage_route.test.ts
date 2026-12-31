import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import path from 'path';
import fs from 'fs';
import Database from 'better-sqlite3';
import { NextRequest } from 'next/server';
import { createApiToken } from '@/lib/auth/api-tokens';
import { setPhase, currentMonth } from '@/lib/db';
import { GET } from '../../app/api/auth/usage/route';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-usage-route.db');

const routeMocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  getEffectivePlan: vi.fn(),
  getLocalUserPlan: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({
  getAuthUser: routeMocks.getAuthUser,
  getEffectivePlan: routeMocks.getEffectivePlan,
  getLocalUserPlan: routeMocks.getLocalUserPlan,
}));

vi.mock('@/lib/local-db', async () => {
  const actual = await vi.importActual<{ getDb: () => Database.Database }>('@/lib/local-db');
  return {
    ...(actual as object),
    getDb: () => db || actual.getDb(),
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
    CREATE TABLE IF NOT EXISTS usage_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      month TEXT NOT NULL,
      scans_count INTEGER NOT NULL DEFAULT 0,
      api_calls INTEGER NOT NULL DEFAULT 0,
      storage_bytes INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT
    );
  `);
  return testDb;
}

let db: Database.Database;

function seedUsage(subjectId: string, apiCalls: number): void {
  db.prepare(
    'INSERT INTO usage_logs (id, user_id, month, scans_count, api_calls, storage_bytes) VALUES (?, ?, ?, 0, ?, 0)',
  ).run(`usage-${subjectId}`, subjectId, currentMonth(), apiCalls);
}

function makeRequest(bearer?: string): NextRequest {
  return new NextRequest('http://localhost/api/auth/usage', {
    headers: bearer ? { authorization: `Bearer ${bearer}` } : {},
  });
}

describe('GET /api/auth/usage (route logic)', () => {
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
    setPhase('usage_logs', 'sqlite');
    routeMocks.getAuthUser.mockReset().mockResolvedValue(null);
    routeMocks.getEffectivePlan.mockReset().mockResolvedValue('ENTERPRISE');
  });

  afterEach(() => {
    for (const id of createdTokenIds) {
      try {
        db.prepare('DELETE FROM api_tokens WHERE id = ?').run(id);
      } catch {
        /* ignore */
      }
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

  async function paidToken(subjectId = 'paid-user'): Promise<string> {
    const created = await createApiToken({ subjectId });
    createdTokenIds.push(created.id);
    return created.token;
  }

  it('401 when there is no caller and no token', async () => {
    const res = await GET(makeRequest());
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: 'Invalid or expired API token.' });
  });

  it('401 for an invalid bearer token', async () => {
    const res = await GET(makeRequest('sntl_garbage'));
    expect(res.status).toBe(401);
  });

  it('101/100k remaining with fresh usage under an ENTERPRISE quota', async () => {
    seedUsage('paid-user', 101);
    const token = await paidToken('paid-user');
    const res = await GET(makeRequest(token));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toMatchObject({
      subjectId: 'paid-user',
      plan: 'ENTERPRISE',
      period: currentMonth(),
      used: 101,
      limit: 100000,
      remaining: 99899,
    });
    expect(body.ratio).toBeCloseTo(101 / 100000, 5);
  });

  it('clamps remaining/ratio at zero when the quota is exhausted', async () => {
    seedUsage('paid-user', 100000);
    const token = await paidToken('paid-user');
    const res = await GET(makeRequest(token));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toMatchObject({ used: 100000, limit: 100000, remaining: 0 });
    expect(body.ratio).toBe(1);
  });

  it('reports used=0 for a caller with no usage row yet', async () => {
    const token = await paidToken('fresh-user');
    const res = await GET(makeRequest(token));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toMatchObject({ used: 0, limit: 100000, remaining: 100000, ratio: 0 });
  });

  it('limits to 0 for a no-plan caller (FREE)', async () => {
    routeMocks.getEffectivePlan.mockResolvedValue(null);
    const created = await createApiToken({ subjectId: 'free-user' });
    createdTokenIds.push(created.id);
    const res = await GET(makeRequest(created.token));
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ plan: null, used: 0, limit: 0, remaining: 0, ratio: 1 });
  });
});