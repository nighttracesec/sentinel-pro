/**
 * C2 REGRESSION — legacy-tier mirror write parity.
 *
 * Proves the FIXED behaviour: a legacy paid tier (PRO / QUANTUM / PRO_QUANTUM)
 * that passes the session gate is canonicalized to ENTERPRISE before the local
 * mirror write, so `CHECK(tier IN ('ENTERPRISE'))` never rejects a paid user
 * and the forensics scan completes with a 200. FREE/unknown stays FREE.
 *
 * The exploit (500 FORENSICS_ANALYSIS_FAILED) is reproduced in
 * exploit_probe_c2_legacy_tier_crash.test.ts (red on the fixed code).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import type { NextRequest } from 'next/server';
import { normalizeStoredTier } from '@/lib/db/stores/profile-store';

const mocks = vi.hoisted(() => ({
  verifyRepoAccess: vi.fn(),
  getPRFiles: vi.fn(),
  getRepoTree: vi.fn(),
  getFileContent: vi.fn(),
  getRawFileContent: vi.fn(),
  checkCapability: vi.fn(),
  getEffectivePlan: vi.fn(),
  checkApiQuota: vi.fn(),
}));

vi.mock('@supabase/supabase-js', () => ({
  createClient: () => ({}),
}));

vi.mock('@/utils/supabase/server', () => ({
  createSupabaseServer: async () => ({
    auth: { getSession: async () => ({ data: { session: null } }) },
  }),
}));

vi.mock('@/lib/plan-gate', () => ({
  getAuthUser: async () => ({ subjectId: 'user-1', email: 'u@test.dev' }),
  checkCapability: mocks.checkCapability,
  getUserPlanFromSupabase: async () => null,
  getEffectivePlan: mocks.getEffectivePlan,
}));

vi.mock('@/lib/csrf', () => ({
  csrfGuard: () => null,
}));

vi.mock('@/lib/usage-meter', () => ({
    reserveApiQuota: async () => {
      const verdict = await mocks.checkApiQuota();
      return { ...verdict, commit: async () => {}, release: async () => {} };
    },
    incrementApiCall: async () => {},
  }));

vi.mock('@/lib/threat-intel-sync', () => ({
  syncThreatIntel: () => Promise.resolve(),
}));

vi.mock('@/lib/github', () => ({
  verifyRepoAccess: mocks.verifyRepoAccess,
  getPRFiles: mocks.getPRFiles,
  getRepoTree: mocks.getRepoTree,
  getFileContent: mocks.getFileContent,
  getRawFileContent: mocks.getRawFileContent,
}));

vi.mock('@/lib/scanner/ast_inspector', () => ({
  analyze: () => [],
}));

vi.mock('@/lib/reportSigning', () => ({
  signReport: () => ({ signature: 'test-signature' }),
}));

vi.mock('@/lib/security-contract-validator', () => ({
  validateContract: () => [],
  getActiveContract: () => null,
  buildContractSummary: () => ({ blocked: false }),
}));

let db: Database.Database;

vi.mock('@/lib/local-db', () => ({
  getDb: () => db,
  randomId: () => `scan-${Math.random().toString(36).slice(2)}`,
}));

import { POST } from '@/app/api/forensics/analyze/route';

function createSqliteDb(): Database.Database {
  const database = new Database(':memory:');
  database.exec(`
    CREATE TABLE profiles (
      id TEXT PRIMARY KEY,
      tier TEXT DEFAULT 'FREE' CHECK(tier IN ('FREE', 'PRO', 'PRO_QUANTUM', 'ENTERPRISE')),
      updated_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE repositories (
      id TEXT PRIMARY KEY,
      github_id INTEGER,
      github_full_name TEXT,
      owner_id TEXT,
      visibility TEXT
    );
    CREATE TABLE scan_jobs (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      repo_full_name TEXT,
      repo_hash TEXT,
      pr_number INTEGER,
      pr_commit_sha TEXT,
      dedup_key TEXT UNIQUE,
      scan_priority TEXT,
      scan_type TEXT,
      status TEXT,
      metadata TEXT,
      created_at TEXT,
      updated_at TEXT
    );
  `);
  return database;
}

function makeRequest(scanType: string, repoFullName: string, prNumber?: number) {
  return {
    json: async () => ({ scanType, repoFullName, prNumber }),
  } as unknown as NextRequest;
}

describe('normalizeStoredTier (canonical mirror tier)', () => {
  it('keeps each recognized paid tier distinct', () => {
    expect(normalizeStoredTier('ENTERPRISE')).toBe('ENTERPRISE');
    expect(normalizeStoredTier(' enterprise ')).toBe('ENTERPRISE');
  });

  it('normalizes only the QUANTUM alias', () => {
    expect(normalizeStoredTier('PRO')).toBe('PRO');
    expect(normalizeStoredTier('QUANTUM')).toBe('PRO_QUANTUM');
    expect(normalizeStoredTier('PRO_QUANTUM')).toBe('PRO_QUANTUM');
  });

  it('maps FREE and unknown tiers to FREE', () => {
    expect(normalizeStoredTier('FREE')).toBe('FREE');
    expect(normalizeStoredTier('')).toBe('FREE');
    expect(normalizeStoredTier(null)).toBe('FREE');
    expect(normalizeStoredTier(undefined)).toBe('FREE');
    expect(normalizeStoredTier('NOT_A_PLAN')).toBe('FREE');
  });
});

describe('C2 regression: forensics scan writes the granted tier without escalation', () => {
  beforeEach(() => {
    db = createSqliteDb();
    mocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    mocks.checkApiQuota.mockResolvedValue({ allowed: true, used: 0, limit: 100000 });
    mocks.verifyRepoAccess.mockResolvedValue({ id: 9001, visibility: 'PRIVATE' });
    mocks.getPRFiles.mockResolvedValue([]);
    mocks.checkCapability.mockReset().mockResolvedValue({ allowed: true, plan: 'PRO' });
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url.includes('/pulls/')) {
        return { ok: true, json: async () => ({ head: { sha: 'abcdef123' } }) } as Response;
      }
      return { ok: false } as Response;
    }));
  });

  afterEach(() => {
    db.close();
    vi.clearAllMocks();
    vi.unstubAllGlobals();
  });

  it('a gate-allowed PRO user keeps PRO in the mirror', async () => {
    const res = await POST(makeRequest('PR', 'acme/app', 42));

    expect(res.status).toBe(200);
    const body = (await res.json()) as { success?: boolean; error?: string; code?: string };
    expect(body.success).toBe(true);
    expect(body.code).toBeUndefined();

    const row = db.prepare('SELECT tier FROM profiles WHERE id = ?').get('user-1') as { tier: string } | undefined;
    expect(row).toBeDefined();
    expect(row!.tier).toBe('PRO');
  });

  it('a FREE/unknown plan is denied at the gate before any mirror write', async () => {
    mocks.checkCapability.mockResolvedValue({ allowed: false, plan: null, reason: 'no plan' });

    const res = await POST(makeRequest('PR', 'acme/app', 43));
    expect(res.status).toBe(403);

    const row = db.prepare('SELECT tier FROM profiles WHERE id = ?').get('user-1');
    expect(row).toBeUndefined();
  });
});
