import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import {
  createApiToken,
  validateApiToken,
  revokeApiToken,
  listApiTokens,
  hashToken,
} from '../../lib/auth/api-tokens';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-api-tokens.db');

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

describe('api-tokens', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
  });

  afterEach(() => {
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* cleanup */ }
  });

  it('create returns a sntl_ token longer than 40 chars', async () => {
    const created = await createApiToken({ subjectId: 'user-1' });
    expect(created.token.startsWith('sntl_')).toBe(true);
    expect(created.token.length).toBeGreaterThan(40);
    expect(typeof created.id).toBe('string');
    expect(created.expiresAt).toBeGreaterThan(Date.now());
  });

  it('stores only the sha256 hash, never the raw token', async () => {
    const { token, id } = await createApiToken({ subjectId: 'user-1' });
    const row = db.prepare('SELECT token_hash FROM api_tokens WHERE id = ?').get(id) as { token_hash: string };
    expect(row.token_hash).toBe(hashToken(token));
    expect(row.token_hash).not.toBe(token);
    expect(row.token_hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('validate round-trips subjectId, scopes and expiresAt', async () => {
    const created = await createApiToken({ subjectId: 'user-2', label: 'cli' });
    const validated = await validateApiToken(created.token);
    expect(validated).not.toBeNull();
    expect(validated!.subjectId).toBe('user-2');
    expect(validated!.scopes).toEqual(['consumer']);
    expect(validated!.expiresAt).toBe(created.expiresAt);
  });

  it('validate with a wrong token returns null', async () => {
    await createApiToken({ subjectId: 'user-3' });
    expect(await validateApiToken('sntl_definitely-not-the-issued-token')).toBeNull();
  });

  it('validate with an expired token returns null', async () => {
    const created = await createApiToken({ subjectId: 'user-4', expiresInDays: -1 });
    expect(created.expiresAt).toBeLessThan(Date.now());
    expect(await validateApiToken(created.token)).toBeNull();
  });

  it('revoke makes subsequent validation return null and is idempotent', async () => {
    const created = await createApiToken({ subjectId: 'user-5' });
    expect(await validateApiToken(created.token)).not.toBeNull();
    await revokeApiToken(created.id);
    expect(await validateApiToken(created.token)).toBeNull();
    await expect(revokeApiToken(created.id)).resolves.toBeUndefined();
  });

  it('list never exposes token_hash or the raw token', async () => {
    const a = await createApiToken({ subjectId: 'user-6', label: 'alpha' });
    const b = await createApiToken({ subjectId: 'user-7' });

    const tokens = await listApiTokens();
    const rawSecrets = [a.token, b.token, hashToken(a.token), hashToken(b.token)];

    for (const item of tokens) {
      expect(item).toHaveProperty('id');
      expect(item).toHaveProperty('subjectId');
      expect(item).toHaveProperty('label');
      expect(item).toHaveProperty('scopes');
      expect(item).toHaveProperty('expiresAt');
      expect(item).toHaveProperty('createdAt');
      expect(item).toHaveProperty('lastUsedAt');
      expect(item).not.toHaveProperty('token_hash');
      expect(item).not.toHaveProperty('tokenHash');
      expect(item).not.toHaveProperty('token');
    }

    expect(tokens).toHaveLength(2);
    expect(tokens.find((t) => t.label === 'alpha')).toBeDefined();
    expect(tokens.find((t) => t.id === a.id)!.scopes).toEqual(['consumer']);

    const serialized = JSON.stringify(tokens);
    for (const secret of rawSecrets) {
      expect(serialized).not.toContain(secret);
    }
  });
});
