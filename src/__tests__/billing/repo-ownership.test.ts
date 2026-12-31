/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-repo-ownership.db');

const mocks = vi.hoisted(() => ({
  fetchGitHub: vi.fn(),
  supabaseRepoRows: vi.fn(),
}));

vi.mock('@/core/engine/pr_scanner_service', () => ({
  PRScannerService: { fetchGitHub: mocks.fetchGitHub },
}));

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: () => ({
    from: () => ({
      select: () => {
        const q: any = {
          filters: [] as { col: string; val: unknown }[],
          eq(col: string, val: unknown) { q.filters.push({ col, val }); return q; },
          ilike(col: string, val: unknown) { q.filters.push({ col, val }); return q; },
          async maybeSingle() {
            return { data: mocks.supabaseRepoRows() || null, error: null };
          },
        };
        return q;
      },
    }),
  }),
}));

import { resolveOwnedRepo } from '@/lib/repo-ownership';

function createSqliteDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS repositories (
      id TEXT PRIMARY KEY,
      github_id INTEGER,
      github_full_name TEXT,
      owner_id TEXT,
      visibility TEXT
    );
  `);
  return db;
}

let db: Database.Database;

vi.mock('@/lib/local-db', async () => {
  const actual = await vi.importActual('@/lib/local-db');
  const origGetDb = (actual as { getDb: () => Database.Database }).getDb;
  return {
    ...actual as object,
    getDb: () => db || origGetDb(),
    randomId: () => `gen-${Math.random().toString(36).slice(2)}`,
  };
});

describe('resolveOwnedRepo ownership validation', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
    db = createSqliteDb();
    mocks.fetchGitHub.mockReset();
    mocks.supabaseRepoRows.mockReset();
  });

  afterEach(() => {
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
  });

  it('returns the local repo when owned by the user', async () => {
    db.prepare("INSERT INTO repositories (id, github_id, github_full_name, owner_id) VALUES ('r1', 1, 'me/repo', 'user-1')").run();
    const res = await resolveOwnedRepo('me/repo', 'user-1', 'token');
    expect(res?.id).toBe('r1');
    expect(mocks.fetchGitHub).not.toHaveBeenCalled();
  });

  it('does NOT return a repo owned by someone else', async () => {
    db.prepare("INSERT INTO repositories (id, github_id, github_full_name, owner_id) VALUES ('r2', 2, 'other/repo', 'user-other')").run();
    mocks.fetchGitHub.mockRejectedValue(new Error('GitHub API Error: 404'));
    mocks.supabaseRepoRows.mockReturnValue(null);
    const res = await resolveOwnedRepo('other/repo', 'user-1', 'token');
    expect(res).toBeNull();
  });

  it('matches an owned repo case-insensitively (stored casing preserved)', async () => {
    db.prepare("INSERT INTO repositories (id, github_id, github_full_name, owner_id) VALUES ('r3', 3, 'Octocat/Hello-World', 'user-1')").run();
    const res = await resolveOwnedRepo('octocat/hello-world', 'user-1', 'token');
    expect(res?.id).toBe('r3');
    expect(mocks.fetchGitHub).not.toHaveBeenCalled();
  });

  it('attributes a repo only when the caller token can read it (GitHub 200)', async () => {
    mocks.fetchGitHub.mockResolvedValue({ id: 99, private: true });
    const res = await resolveOwnedRepo('new/repo', 'user-1', 'valid-token');
    expect(res?.id).toBeDefined();
    const row = db.prepare('SELECT owner_id, visibility FROM repositories WHERE github_full_name = ?').get('new/repo') as { owner_id: string; visibility: string };
    expect(row.owner_id).toBe('user-1');
    expect(row.visibility).toBe('PRIVATE');
  });

  it('never attributes a repo when the token cannot read it (403/404)', async () => {
    mocks.fetchGitHub.mockRejectedValue(new Error('GitHub API Error: 403'));
    mocks.supabaseRepoRows.mockReturnValue(null);
    const res = await resolveOwnedRepo('private/other', 'user-1', 'bad-token');
    expect(res).toBeNull();
    const count = db.prepare('SELECT COUNT(*) as c FROM repositories').get() as { c: number };
    expect(count.c).toBe(0);
  });

  it('falls back to Supabase only for repos the SAME user previously scanned', async () => {
    mocks.fetchGitHub.mockRejectedValue(new Error('GitHub API Error: 404'));
    mocks.supabaseRepoRows.mockReturnValue({ id: 'su-repo', github_id: 123 });
    const res = await resolveOwnedRepo('shared/repo', 'user-1', 'token');
    expect(res?.id).toBe('su-repo');
    const row = db.prepare('SELECT owner_id FROM repositories WHERE github_full_name = ?').get('shared/repo') as { owner_id: string };
    expect(row.owner_id).toBe('user-1');
  });

  it('does not use the Supabase fallback for a repo owned by a different user', async () => {
    mocks.fetchGitHub.mockRejectedValue(new Error('GitHub API Error: 404'));
    mocks.supabaseRepoRows.mockReturnValue(null);
    const res = await resolveOwnedRepo('other/repo', 'user-1', 'token');
    expect(res).toBeNull();
  });
});
