import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-dual-write.db');

let testSqliteDb: Database.Database;
let mockSupabaseData: Record<string, unknown[]> = {};
let mockSupabaseFailNext = false;

function createSqliteDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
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
  const origGetDb = (actual as { getDb: () => Database.Database }).getDb;
  return {
    ...actual as object,
    getDb: () => testSqliteDb || origGetDb(),
  };
});

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: () => ({
    from: (table: string) => {
      const chain: Record<string, unknown> = {};
      chain.select = (cols?: string) => {
        const selChain: Record<string, unknown> = {};
        selChain.eq = (col: string, val: unknown) => {
          const eqChain: Record<string, unknown> = {};
          eqChain.maybeSingle = async () => {
            if (mockSupabaseFailNext) {
              mockSupabaseFailNext = false;
              return { data: null, error: new Error('mock Supabase failure') };
            }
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
        selChain.order = () => ({
          limit: () => ({ single: async () => ({ data: null, error: null }) }),
        });
        selChain.limit = () => ({
          single: async () => ({ data: null, error: null }),
        });
        selChain.maybeSingle = async () => {
          if (mockSupabaseFailNext) {
            mockSupabaseFailNext = false;
            return { data: null, error: new Error('mock Supabase failure') };
          }
          return { data: null, error: null };
        };
        return selChain;
      };
      chain.insert = async (values: unknown) => {
        if (mockSupabaseFailNext) {
          mockSupabaseFailNext = false;
          return { error: new Error('mock Supabase failure') };
        }
        if (!mockSupabaseData[table]) mockSupabaseData[table] = [];
        (mockSupabaseData[table] as Record<string, unknown>[]).push(values as Record<string, unknown>);
        return { error: null };
      };
      chain.upsert = async (values: unknown) => {
        if (mockSupabaseFailNext) {
          mockSupabaseFailNext = false;
          return { error: new Error('mock Supabase failure') };
        }
        const v = values as Record<string, unknown>;
        if (!mockSupabaseData[table]) mockSupabaseData[table] = [];
        const tableData = mockSupabaseData[table] as Record<string, unknown>[];
        const existingIdx = tableData.findIndex(
          (r: Record<string, unknown>) => r.id === v.id
        );
        if (existingIdx >= 0) {
          tableData[existingIdx] = { ...tableData[existingIdx], ...v as Record<string, unknown> };
        } else {
          tableData.push(v);
        }
        return { error: null };
      };
      chain.update = () => ({
        eq: () => ({ maybeSingle: async () => ({ data: null, error: null }) }),
      });
      return chain;
    },
    rpc: async (name: string, params: Record<string, unknown>) => {
      if (mockSupabaseFailNext) {
        mockSupabaseFailNext = false;
        return { data: null, error: new Error('mock Supabase failure') };
      }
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

describe('Dual-write consistency: usage_logs', () => {
  beforeEach(async () => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
    testSqliteDb = createSqliteDb();
    mockSupabaseData = {};
    mockSupabaseFailNext = false;
    vi.resetModules();
    const { resetMetrics, setPhase } = await import('@/lib/db');
    resetMetrics();
    setPhase('usage_logs', 'dual');
    setPhase('daily_scan_logs', 'dual');
    setPhase('profiles', 'dual');
  });

  afterEach(() => {
    testSqliteDb.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
  });

  it('writes to both SQLite and Supabase on incrementScanCount', async () => {
    const { incrementScanCount } = await import('@/lib/db/stores/usage-store');
    const userId = 'test-user-1';
    await incrementScanCount(userId);
    const sqliteRow = testSqliteDb.prepare(
      'SELECT scans_count FROM usage_logs WHERE user_id = ?'
    ).get(userId) as { scans_count: number } | undefined;
    expect(sqliteRow).toBeDefined();
    expect(sqliteRow!.scans_count).toBe(1);
    const usageRows = (mockSupabaseData['usage_logs'] || []) as Record<string, unknown>[];
    const supabaseRow = usageRows.find(
      (r: Record<string, unknown>) => r.user_id === userId
    );
    expect(supabaseRow).toBeDefined();
    expect(supabaseRow!.scans_count).toBe(1);
  });

  it('maintains consistent counts after 100 increments', async () => {
    const { incrementScanCount } = await import('@/lib/db/stores/usage-store');
    const userId = 'test-user-100';
    for (let i = 0; i < 100; i++) {
      await incrementScanCount(userId);
    }
    const sqliteRow = testSqliteDb.prepare(
      'SELECT scans_count FROM usage_logs WHERE user_id = ?'
    ).get(userId) as { scans_count: number } | undefined;
    expect(sqliteRow).toBeDefined();
    expect(sqliteRow!.scans_count).toBe(100);
    const usageRows = (mockSupabaseData['usage_logs'] || []) as Record<string, unknown>[];
    const supabaseRow = usageRows.find(
      (r: Record<string, unknown>) => r.user_id === userId
    );
    expect(supabaseRow).toBeDefined();
    expect(supabaseRow!.scans_count).toBe(100);
  });

  it('daily_scan_logs consistent between SQLite and Supabase', async () => {
    const { incrementScanCount, getDailyScanCount } = await import('@/lib/db/stores/usage-store');
    const userId = 'test-user-daily';
    for (let i = 0; i < 50; i++) {
      await incrementScanCount(userId);
    }
    const sqliteRow = testSqliteDb.prepare(
      'SELECT scan_count FROM daily_scan_logs WHERE user_id = ?'
    ).get(userId) as { scan_count: number } | undefined;
    expect(sqliteRow).toBeDefined();
    const dailyCount = await getDailyScanCount(userId);
    expect(sqliteRow!.scan_count).toBe(dailyCount);
  });

  it('getUsage reads from SQLite when Supabase returns no data', async () => {
    const { getUsage } = await import('@/lib/db/stores/usage-store');
    const userId = 'test-user-fallback';
    testSqliteDb.prepare(
      "INSERT INTO usage_logs (id, user_id, month, scans_count, api_calls, storage_bytes) VALUES (?, ?, '2026-07', 5, 10, 0)"
    ).run('id-1', userId);
    const usage = await getUsage(userId, '2026-07');
    expect(usage.scansCount).toBe(5);
    expect(usage.apiCalls).toBe(10);
  });

  it('survives Supabase failure without data loss', async () => {
    const { incrementScanCount } = await import('@/lib/db/stores/usage-store');
    const userId = 'test-user-fail';
    mockSupabaseFailNext = true;
    await incrementScanCount(userId);
    const sqliteRow = testSqliteDb.prepare(
      'SELECT scans_count FROM usage_logs WHERE user_id = ?'
    ).get(userId) as { scans_count: number } | undefined;
    expect(sqliteRow).toBeDefined();
    expect(sqliteRow!.scans_count).toBe(1);
  });

  it('reads from SQLite when Supabase phase is sqlite', async () => {
    const { setPhase } = await import('@/lib/db');
    setPhase('usage_logs', 'sqlite');
    testSqliteDb.prepare(
      "INSERT INTO usage_logs (id, user_id, month, scans_count, api_calls, storage_bytes) VALUES (?, ?, '2026-07', 42, 0, 0)"
    ).run('id-2', 'sqlite-only-user');
    mockSupabaseData['usage_logs'] = [{
      user_id: 'sqlite-only-user', month: '2026-07', scans_count: 999, api_calls: 0, storage_bytes: 0
    }];
    const { getUsage } = await import('@/lib/db/stores/usage-store');
    const usage = await getUsage('sqlite-only-user', '2026-07');
    expect(usage.scansCount).toBe(42);
  });
});

describe('Dual-write: profile tier', () => {
  beforeEach(async () => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
    testSqliteDb = createSqliteDb();
    mockSupabaseData = {};
    mockSupabaseFailNext = false;
    vi.resetModules();
    const { resetMetrics, setPhase } = await import('@/lib/db');
    resetMetrics();
    setPhase('profiles', 'dual');
  });

  afterEach(() => {
    testSqliteDb.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
  });

  it('getProfileTier reads from Supabase first when in dual phase', async () => {
    const { getProfileTier } = await import('@/lib/db/stores/profile-store');
    testSqliteDb.prepare("INSERT INTO profiles (id, tier) VALUES (?, ?)").run('dual-user', 'PRO');
    mockSupabaseData['profiles'] = [{ id: 'dual-user', tier: 'PRO_QUANTUM' }];
    const tier = await getProfileTier('dual-user');
    expect(tier).toBe('PRO_QUANTUM');
  }, 15000);

  it('getProfileTier falls back to SQLite when Supabase fails', async () => {
    const { getProfileTier } = await import('@/lib/db/stores/profile-store');
    testSqliteDb.prepare("INSERT INTO profiles (id, tier) VALUES (?, ?)").run('fallback-user', 'ENTERPRISE');
    mockSupabaseFailNext = true;
    const tier = await getProfileTier('fallback-user');
    expect(tier).toBe('ENTERPRISE');
  }, 15000);

  it('getProfileTier returns null when neither DB has a record', async () => {
    const { getProfileTier } = await import('@/lib/db/stores/profile-store');
    const tier = await getProfileTier('nonexistent-user');
    expect(tier).toBeNull();
  }, 15000);
});

describe('Phase switching behavior', () => {
  it('isSqlite returns true for dual and sqlite phases', async () => {
    const { isSqlite, setPhase } = await import('@/lib/db');
    setPhase('test_table', 'dual');
    expect(isSqlite('test_table')).toBe(true);
    setPhase('test_table', 'sqlite');
    expect(isSqlite('test_table')).toBe(true);
    setPhase('test_table', 'supabase');
    expect(isSqlite('test_table')).toBe(false);
  });

  it('isSupabase returns true for dual and supabase phases', async () => {
    const { isSupabase, setPhase } = await import('@/lib/db');
    setPhase('test_table', 'dual');
    expect(isSupabase('test_table')).toBe(true);
    setPhase('test_table', 'supabase');
    expect(isSupabase('test_table')).toBe(true);
    setPhase('test_table', 'sqlite');
    expect(isSupabase('test_table')).toBe(false);
  });

  it('getPhase returns correct phase', async () => {
    const { getPhase, setPhase } = await import('@/lib/db');
    setPhase('test_table', 'supabase');
    expect(getPhase('test_table')).toBe('supabase');
  });
});
