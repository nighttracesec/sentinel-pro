import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-repositories-store.db');

const mocks = vi.hoisted(() => ({
  supabaseRepoRows: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: () => ({
    from: () => ({
      select: () => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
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

import { findOwnedRepo, findOwnedRepoById, countReposByOwner, upsertRepository } from '@/lib/db/stores/repositories-store';

function createSqliteDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS repositories (
      id TEXT PRIMARY KEY,
      github_id INTEGER,
      github_full_name TEXT NOT NULL,
      owner_id TEXT,
      visibility TEXT DEFAULT 'PUBLIC',
      UNIQUE(owner_id, github_id)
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
  };
});

describe('repositories-store', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
    db = createSqliteDb();
    mocks.supabaseRepoRows.mockReset();
  });

  afterEach(() => {
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
  });

  it('findOwnedRepo matches a repo stored with mixed casing', async () => {
    db.prepare("INSERT INTO repositories (id, github_id, github_full_name, owner_id, visibility) VALUES ('r1', 1, 'Octocat/Hello-World', 'user-1', 'PUBLIC')").run();
    const found = await findOwnedRepo('octocat/hello-world', 'user-1');
    expect(found?.id).toBe('r1');
  });

  it('findOwnedRepo does not match a repo owned by someone else', async () => {
    db.prepare("INSERT INTO repositories (id, github_id, github_full_name, owner_id) VALUES ('r2', 2, 'other/repo', 'user-other')").run();
    const found = await findOwnedRepo('other/repo', 'user-1');
    expect(found).toBeNull();
  });

  it('findOwnedRepoById returns the owned repo and not another owner repo', async () => {
    db.prepare("INSERT INTO repositories (id, github_full_name, owner_id) VALUES ('r3', 'me/repo', 'user-1')").run();
    expect((await findOwnedRepoById('r3', 'user-1'))?.github_full_name).toBe('me/repo');
    expect(await findOwnedRepoById('r3', 'user-other')).toBeNull();
  });

  it('countReposByOwner counts only the owner repositories', async () => {
    db.prepare("INSERT INTO repositories (id, github_full_name, owner_id) VALUES ('r1', 'a/repo', 'user-1')").run();
    db.prepare("INSERT INTO repositories (id, github_full_name, owner_id) VALUES ('r2', 'b/repo', 'user-1')").run();
    db.prepare("INSERT INTO repositories (id, github_full_name, owner_id) VALUES ('r3', 'c/repo', 'user-other')").run();
    expect(await countReposByOwner('user-1')).toBe(2);
    expect(await countReposByOwner('user-other')).toBe(1);
    expect(await countReposByOwner('nobody')).toBe(0);
  });

  it('upsertRepository inserts new rows with a PUBLIC default visibility', async () => {
    await upsertRepository({ id: 'u1', github_id: 7, github_full_name: 'new/repo', owner_id: 'user-1' });
    const row = db.prepare('SELECT visibility FROM repositories WHERE id = ?').get('u1') as { visibility: string };
    expect(row.visibility).toBe('PUBLIC');
  });

  it('upsertRepository is idempotent on conflict (INSERT OR IGNORE)', async () => {
    db.prepare("INSERT INTO repositories (id, github_id, github_full_name, owner_id, visibility) VALUES ('u1', 7, 'new/repo', 'user-1', 'PRIVATE')").run();
    await upsertRepository({ id: 'u1', github_id: 7, github_full_name: 'new/repo', owner_id: 'user-1', visibility: 'PUBLIC' });
    const row = db.prepare('SELECT visibility, owner_id FROM repositories WHERE id = ?').get('u1') as { visibility: string; owner_id: string };
    expect(row.visibility).toBe('PRIVATE');
    expect(row.owner_id).toBe('user-1');
    const count = db.prepare('SELECT COUNT(*) as c FROM repositories').get() as { c: number };
    expect(count.c).toBe(1);
  });

  it('P0.2: upsertRepository reuses the owned row id for the same (owner_id, github_id)', async () => {
    db.prepare("INSERT INTO repositories (id, github_id, github_full_name, owner_id, visibility) VALUES ('owned-1', 21, 'a/repo', 'user-1', 'PUBLIC')").run();
    const id = await upsertRepository({ id: 'fresh', github_id: 21, github_full_name: 'a/repo', owner_id: 'user-1', visibility: 'PUBLIC' });
    expect(id).toBe('owned-1');
    const count = db.prepare('SELECT COUNT(*) as c FROM repositories').get() as { c: number };
    expect(count.c).toBe(1);
  });

  it('P0.2: upsertRepository gives another tenant its own coexisting row for the same github_id', async () => {
    db.prepare("INSERT INTO repositories (id, github_id, github_full_name, owner_id, visibility) VALUES ('other-1', 77, 'a/repo', 'user-other', 'PUBLIC')").run();
    const id = await upsertRepository({ id: 'mine-1', github_id: 77, github_full_name: 'a/repo', owner_id: 'user-1', visibility: 'PUBLIC' });
    expect(id).toBe('mine-1');
    const count = db.prepare('SELECT COUNT(*) as c FROM repositories').get() as { c: number };
    expect(count.c).toBe(2);
    const mine = db.prepare('SELECT owner_id FROM repositories WHERE id = ?').get('mine-1') as { owner_id: string };
    expect(mine.owner_id).toBe('user-1');
  });

  it('P0.2: different tenants get distinct repository ids for the same github_id', async () => {
    const idA = await upsertRepository({ id: 'repo-a', github_id: 70, github_full_name: 'shared/repo', owner_id: 'user-a', visibility: 'PUBLIC' });
    const idB = await upsertRepository({ id: 'repo-b', github_id: 70, github_full_name: 'shared/repo', owner_id: 'user-b', visibility: 'PUBLIC' });
    expect(idA).toBe('repo-a');
    expect(idB).toBe('repo-b');
    expect(idA).not.toBe(idB);
    const count = db.prepare('SELECT COUNT(*) as c FROM repositories').get() as { c: number };
    expect(count.c).toBe(2);
  });
});
