import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-concurrency.db');

let testSqliteDb: Database.Database;
let mockSupabaseData: Record<string, unknown[]> = {};

function createSqliteDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = NORMAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS usage_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      month TEXT NOT NULL,
      scans_count INTEGER DEFAULT 0,
      api_calls INTEGER DEFAULT 0,
      storage_bytes INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      UNIQUE(user_id, month)
    );
    CREATE TABLE IF NOT EXISTS daily_scan_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      scan_date TEXT NOT NULL,
      scan_count INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      UNIQUE(user_id, scan_date)
    );
    CREATE TABLE IF NOT EXISTS profiles (
      id TEXT PRIMARY KEY,
      tier TEXT DEFAULT 'FREE',
      updated_at TEXT DEFAULT (datetime('now'))
    );
  `);
  return db;
}

vi.mock('@/lib/local-db', async () => {
  const actual = await vi.importActual('@/lib/local-db');
  return {
    ...actual as object,
    getDb: () => testSqliteDb,
  };
});

function makeFromChain(table: string) {
  const chain: Record<string, unknown> = {};
  chain.select = (cols?: string) => {
    const selChain: Record<string, unknown> = {};
      selChain.eq = (col: string, val: unknown) => {
        const eqChain: Record<string, unknown> = {};
        eqChain.maybeSingle = async () => {
          const tableData = (mockSupabaseData[table] || []) as Record<string, unknown>[];
          const found = tableData.find((r: Record<string, unknown>) => r[col] === val);
          if (found && cols && cols !== '*') {
            const picked: Record<string, unknown> = {};
            for (const c of cols.split(',').map((s: string) => s.trim())) {
              picked[c] = found[c];
            }
            return { data: picked, error: null };
          }
          return { data: found || null, error: null };
        };
        eqChain.single = async () => {
          const tableData = (mockSupabaseData[table] || []) as Record<string, unknown>[];
          const found = tableData.find((r: Record<string, unknown>) => r[col] === val);
          return { data: found || null, error: found ? null : { message: 'not found' } };
        };
      return eqChain;
    };
    selChain.order = () => ({ limit: () => ({ single: async () => ({ data: null, error: null }) }) });
    selChain.limit = () => ({ single: async () => ({ data: null, error: null }) });
    selChain.maybeSingle = async () => ({ data: null, error: null });
    return selChain;
  };
  chain.insert = async (values: unknown) => {
    if (!mockSupabaseData[table]) mockSupabaseData[table] = [];
    (mockSupabaseData[table] as Record<string, unknown>[]).push(values as Record<string, unknown>);
    return { error: null };
  };
  chain.upsert = async (values: unknown) => {
    const v = values as Record<string, unknown>;
    if (!mockSupabaseData[table]) mockSupabaseData[table] = [];
    const tableData = mockSupabaseData[table] as Record<string, unknown>[];
    const existingIdx = tableData.findIndex(
      (r: Record<string, unknown>) => r.id === v.id
    );
    if (existingIdx >= 0) {
      tableData[existingIdx] = { ...tableData[existingIdx], ...v };
    } else {
      tableData.push(v);
    }
    return { error: null };
  };
  chain.update = () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: null }) }) });
  return chain;
}

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: () => ({
    from: (table: string) => makeFromChain(table),
    rpc: async (name: string, params: Record<string, unknown>) => {
      if (name === 'increment_usage_counter') {
        const userId = params.p_user_id as string;
        const month = params.p_month as string;
        const scanDelta = (params.p_scan_delta as number) || 0;
        const apiDelta = (params.p_api_delta as number) || 0;
        if (!mockSupabaseData['usage_logs']) mockSupabaseData['usage_logs'] = [];
        const usageRows = mockSupabaseData['usage_logs'] as Record<string, unknown>[];
        const existing = usageRows.find(
          (r: Record<string, unknown>) => r.user_id === userId && r.month === month
        );
        if (existing) {
          existing.scans_count = ((existing.scans_count as number) || 0) + scanDelta;
          existing.api_calls = ((existing.api_calls as number) || 0) + apiDelta;
        } else {
          usageRows.push({
            id: 'mock-id', user_id: userId, month,
            scans_count: scanDelta, api_calls: apiDelta, storage_bytes: 0,
          });
        }
      }
      if (name === 'increment_daily_scan') {
        const userId = params.p_user_id as string;
        const scanDate = params.p_scan_date as string;
        if (!mockSupabaseData['daily_scan_logs']) mockSupabaseData['daily_scan_logs'] = [];
        const dailyRows = mockSupabaseData['daily_scan_logs'] as Record<string, unknown>[];
        const existing = dailyRows.find(
          (r: Record<string, unknown>) => r.user_id === userId && r.scan_date === scanDate
        );
        if (existing) {
          existing.scan_count = ((existing.scan_count as number) || 0) + 1;
        } else {
          dailyRows.push({
            id: 'mock-id', user_id: userId, scan_date: scanDate, scan_count: 1,
          });
        }
      }
      return { data: null, error: null };
    },
  }),
}));

describe('Concurrency: incrementScanCount', () => {
  beforeEach(async () => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
    testSqliteDb = createSqliteDb();
    mockSupabaseData = {};
    vi.resetModules();
    const { resetMetrics, setPhase } = await import('@/lib/db');
    resetMetrics();
    setPhase('usage_logs', 'dual');
    setPhase('daily_scan_logs', 'dual');
  });

  afterEach(() => {
    testSqliteDb.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
  });

  it('1000 concurrent increments result in scan_count = 1000', async () => {
    const { incrementScanCount } = await import('@/lib/db/stores/usage-store');
    const userId = 'concurrent-user';
    const concurrency = 1000;
    const promises: Promise<void>[] = [];
    for (let i = 0; i < concurrency; i++) {
      promises.push(incrementScanCount(userId));
    }
    await Promise.all(promises);
    const sqliteRow = testSqliteDb.prepare(
      'SELECT scans_count FROM usage_logs WHERE user_id = ?'
    ).get(userId) as { scans_count: number } | undefined;
    expect(sqliteRow).toBeDefined();
    expect(sqliteRow!.scans_count).toBe(concurrency);
    const dailyRow = testSqliteDb.prepare(
      'SELECT scan_count FROM daily_scan_logs WHERE user_id = ?'
    ).get(userId) as { scan_count: number } | undefined;
    expect(dailyRow).toBeDefined();
    expect(dailyRow!.scan_count).toBe(concurrency);
  }, 30000);

  it('two workers incrementing produce correct total', async () => {
    const { incrementScanCount } = await import('@/lib/db/stores/usage-store');
    const userId = 'two-worker-user';
    const count = 500;
    const worker1 = async () => {
      for (let i = 0; i < count; i++) {
        await incrementScanCount(userId);
      }
    };
    const worker2 = async () => {
      for (let i = 0; i < count; i++) {
        await incrementScanCount(userId);
      }
    };
    await Promise.all([worker1(), worker2()]);
    const sqliteRow = testSqliteDb.prepare(
      'SELECT scans_count FROM usage_logs WHERE user_id = ?'
    ).get(userId) as { scans_count: number } | undefined;
    expect(sqliteRow).toBeDefined();
    expect(sqliteRow!.scans_count).toBe(count * 2);
  }, 30000);

  it('sequential batches produce correct total', async () => {
    const { incrementScanCount } = await import('@/lib/db/stores/usage-store');
    const userId = 'batch-user';
    const batches = 10;
    const perBatch = 100;
    for (let b = 0; b < batches; b++) {
      const promises: Promise<void>[] = [];
      for (let i = 0; i < perBatch; i++) {
        promises.push(incrementScanCount(userId));
      }
      await Promise.all(promises);
    }
    const sqliteRow = testSqliteDb.prepare(
      'SELECT scans_count FROM usage_logs WHERE user_id = ?'
    ).get(userId) as { scans_count: number } | undefined;
    expect(sqliteRow).toBeDefined();
    expect(sqliteRow!.scans_count).toBe(batches * perBatch);
  }, 30000);

  it('1000 concurrent incrementApiCalls result in api_calls = 1000', async () => {
    const { incrementApiCall } = await import('@/lib/db/stores/usage-store');
    const userId = 'api-user';
    const concurrency = 1000;
    const promises: Promise<void>[] = [];
    for (let i = 0; i < concurrency; i++) {
      promises.push(incrementApiCall(userId));
    }
    await Promise.all(promises);
    const sqliteRow = testSqliteDb.prepare(
      'SELECT api_calls FROM usage_logs WHERE user_id = ?'
    ).get(userId) as { api_calls: number } | undefined;
    expect(sqliteRow).toBeDefined();
    expect(sqliteRow!.api_calls).toBe(concurrency);
  }, 30000);
});

describe('Concurrency: getProfileTier under load', () => {
  beforeEach(async () => {
    mockSupabaseData = {};
    vi.resetModules();
    const { resetMetrics, setPhase } = await import('@/lib/db');
    resetMetrics();
    setPhase('profiles', 'dual');
  });

  afterEach(() => {
    mockSupabaseData = {};
  });

  it('100 concurrent reads return consistent results', async () => {
    const { getProfileTier } = await import('@/lib/db/stores/profile-store');
    mockSupabaseData['profiles'] = [{ id: 'read-user', tier: 'PRO_QUANTUM' }];
    const promises: Promise<string | null>[] = [];
    for (let i = 0; i < 100; i++) {
      promises.push(getProfileTier('read-user'));
    }
    const results = await Promise.all(promises);
    for (const tier of results) {
      expect(tier).toBe('PRO_QUANTUM');
    }
  }, 30000);
});
