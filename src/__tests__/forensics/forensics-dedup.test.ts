import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import type { NextRequest } from 'next/server';

const mocks = vi.hoisted(() => ({
  verifyRepoAccess: vi.fn(),
  getPRFiles: vi.fn(),
  getRepoTree: vi.fn(),
  getFileContent: vi.fn(),
  getRawFileContent: vi.fn(),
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
  checkCapability: async () => ({ allowed: true, plan: 'PRO' }),
  getUserPlanFromSupabase: async () => null,
  getEffectivePlan: mocks.getEffectivePlan,
}));

vi.mock('@/lib/csrf', () => ({
  csrfGuard: () => null,
}));

vi.mock('@/lib/usage-meter', () => ({
  // The routes now reserve instead of check-then-increment. Wrapping the
  // existing checkApiQuota mock keeps every quota assertion in this file
  // written against the same { allowed, used, limit } verdict.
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
      tier TEXT DEFAULT 'FREE',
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

describe('forensics PR re-scan dedup (dedup_key includes commit SHA)', () => {
  beforeEach(() => {
    db = createSqliteDb();
    mocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    mocks.checkApiQuota.mockResolvedValue({ allowed: true, used: 0, limit: 100000 });
    mocks.verifyRepoAccess.mockResolvedValue({ id: 9001, visibility: 'PRIVATE' });
    mocks.getPRFiles.mockResolvedValue([]);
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

  it('returns alreadyQueued 200 when the same PR + commit is already queued', async () => {
    db.prepare(
      `INSERT INTO scan_jobs (id, user_id, repo_full_name, repo_hash, pr_number, pr_commit_sha, dedup_key, scan_priority, scan_type, status, metadata, created_at)
       VALUES ('job-1', 'user-1', 'acme/app', 'h1', 42, 'abcdef123', 'acme/app#42@abcdef123', 'P2', 'PR', 'PROCESSING', '{}', datetime('now'))`
    ).run();

    const res = await POST(makeRequest('PR', 'acme/app', 42));
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.alreadyQueued).toBe(true);
    expect(body.scanJobId).toBe('job-1');
    expect(body.summary.scan_status).toBe('PROCESSING');
    expect(mocks.getPRFiles).not.toHaveBeenCalled();

    const count = db.prepare('SELECT COUNT(*) as c FROM scan_jobs WHERE dedup_key = ?').get('acme/app#42@abcdef123') as { c: number };
    expect(count.c).toBe(1);
  });

  it('allows a NEW scan when the PR has a new commit SHA (no false dedup)', async () => {
    db.prepare(
      `INSERT INTO scan_jobs (id, user_id, repo_full_name, repo_hash, pr_number, pr_commit_sha, dedup_key, scan_priority, scan_type, status, metadata, created_at)
       VALUES ('job-old', 'user-1', 'acme/app', 'h1', 42, 'abcdef123', 'acme/app#42@abcdef123', 'P2', 'PR', 'COMPLETED', '{}', datetime('now'))`
    ).run();

    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, json: async () => ({ head: { sha: 'cafeBABE99' } }) }) as unknown as Response));

    const res = await POST(makeRequest('PR', 'acme/app', 42));
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.alreadyQueued).toBeUndefined();
    expect(body.success).toBe(true);

    const row = db.prepare('SELECT * FROM scan_jobs WHERE dedup_key = ?').get('acme/app#42@cafeBABE99') as { id: string } | undefined;
    expect(row).toBeDefined();

    const count = db.prepare('SELECT COUNT(*) as c FROM scan_jobs').get() as { c: number };
    expect(count.c).toBe(2);
  });

  it('falls back to PR-only dedup when the commit SHA cannot be resolved', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false } as Response)));
    db.prepare(
      `INSERT INTO scan_jobs (id, user_id, repo_full_name, repo_hash, pr_number, pr_commit_sha, dedup_key, scan_priority, scan_type, status, metadata, created_at)
       VALUES ('job-nosha', 'user-1', 'acme/app', 'h1', 42, NULL, 'acme/app#42', 'P2', 'PR', 'PROCESSING', '{}', datetime('now'))`
    ).run();

    const res = await POST(makeRequest('PR', 'acme/app', 42));
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.alreadyQueued).toBe(true);
    expect(body.scanJobId).toBe('job-nosha');
  });
});
