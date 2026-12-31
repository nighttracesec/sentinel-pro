import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import {
  createApiToken,
  validateApiToken,
  listApiTokensForSubject,
  deleteApiTokenOwnedBy,
  hashToken,
} from '../../lib/auth/api-tokens';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-api-tokens-scopes.db');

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

vi.mock('@/lib/local-db', async () => {
  const actual = await vi.importActual('@/lib/local-db');
  const origGetDb = (actual as { getDb: () => Database.Database }).getDb;
  return {
    ...(actual as object),
    getDb: () => db || origGetDb(),
  };
});

describe('api token scopes and ownership', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
  });

  afterEach(() => {
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* cleanup */ }
  });

  it('defaults to the consumer umbrella scope when none is supplied', async () => {
    const created = await createApiToken({ subjectId: 'a' });
    expect(await validateApiToken(created.token)).toMatchObject({ scopes: ['consumer'] });
  });

  it('persists and round-trips a narrow scan-only scope', async () => {
    const created = await createApiToken({ subjectId: 'a', scopes: ['scan'] });
    expect(await validateApiToken(created.token)).toMatchObject({ scopes: ['scan'] });
  });

  it('drops unknown scopes and falls back to consumer when nothing valid remains', async () => {
    const created = await createApiToken({ subjectId: 'a', scopes: ['scan', 'god-mode', 'readme'] });
    expect(await validateApiToken(created.token)).toMatchObject({ scopes: ['scan'] });

    const allBad = await createApiToken({ subjectId: 'a', scopes: ['nope', 'admin'] });
    expect(await validateApiToken(allBad.token)).toMatchObject({ scopes: ['consumer'] });
  });

  it('deduplicates repeated scopes', async () => {
    const created = await createApiToken({ subjectId: 'a', scopes: ['scan', 'scan', 'lookup'] });
    expect(await validateApiToken(created.token)).toMatchObject({ scopes: ['scan', 'lookup'] });
  });

  it('listApiTokensForSubject returns only the caller-owned tokens', async () => {
    const ownerToken = await createApiToken({ subjectId: 'owner', label: 'own', scopes: ['lookup'] });
    await createApiToken({ subjectId: 'other', label: 'not-mine' });

    const list = await listApiTokensForSubject('owner');
    expect(list).toHaveLength(1);
    expect(list[0]!.id).toBe(ownerToken.id);
    expect(list[0]).toMatchObject({ label: 'own', scopes: ['lookup'] });
    expect(list[0]).not.toHaveProperty('token_hash');
    expect(JSON.stringify(list)).not.toContain(hashToken(ownerToken.token));
  });

  it('deleteApiTokenOwnedBy cannot delete a token owned by someone else', async () => {
    const victim = await createApiToken({ subjectId: 'victim' });
    expect(await deleteApiTokenOwnedBy(victim.id, 'attacker')).toBe(false);
    expect(await validateApiToken(victim.token)).not.toBeNull();

    expect(await deleteApiTokenOwnedBy(victim.id, 'victim')).toBe(true);
    expect(await validateApiToken(victim.token)).toBeNull();
  });

  it('listApiTokensForSubject is empty for an unknown or empty subject', async () => {
    expect(await listApiTokensForSubject('')).toEqual([]);
    expect(await listApiTokensForSubject('ghost')).toEqual([]);
  });
});