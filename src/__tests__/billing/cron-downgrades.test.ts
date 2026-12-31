import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-cron.db');

function createTestDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS profiles (
      id TEXT PRIMARY KEY,
      tier TEXT DEFAULT 'FREE',
      scheduled_tier TEXT,
      updated_at TEXT DEFAULT (datetime('now'))
    );
  `);
  return db;
}

describe('cron downgrades SQLite update', () => {
  let db: Database.Database;

  beforeAll(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
    db = createTestDb();
  });

  afterAll(() => {
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
  });

  it('updates tier and clears scheduled_tier for a user', () => {
    db.prepare("INSERT INTO profiles (id, tier, scheduled_tier, updated_at) VALUES ('user-1', 'PRO_QUANTUM', 'PRO', datetime('now'))").run();

    const newTier = 'PRO';
    db.prepare("UPDATE profiles SET tier = ?, updated_at = datetime('now') WHERE id = ?").run(newTier, 'user-1');
    db.prepare('UPDATE profiles SET scheduled_tier = NULL WHERE id = ?').run('user-1');

    const row = db.prepare('SELECT tier, scheduled_tier FROM profiles WHERE id = ?').get('user-1') as { tier: string; scheduled_tier: string | null };
    expect(row.tier).toBe('PRO');
    expect(row.scheduled_tier).toBeNull();
  });

  it('updates updated_at timestamp on tier change', () => {
    db.prepare("INSERT INTO profiles (id, tier, updated_at) VALUES ('user-2', 'FREE', '2024-01-01 00:00:00')").run();

    db.prepare("UPDATE profiles SET tier = ?, updated_at = datetime('now') WHERE id = ?").run('PRO', 'user-2');

    const row = db.prepare('SELECT updated_at FROM profiles WHERE id = ?').get('user-2') as { updated_at: string };
    expect(new Date(row.updated_at).getTime()).toBeGreaterThan(new Date('2024-01-01').getTime());
  });

  it('handles non-existent user gracefully (no rows updated)', () => {
    const result = db.prepare("UPDATE profiles SET tier = ?, updated_at = datetime('now') WHERE id = ?").run('PRO', 'nonexistent-user');
    expect(result.changes).toBe(0);
  });

  it('clears scheduled_tier but leaves other fields intact', () => {
    db.prepare("INSERT INTO profiles (id, tier, scheduled_tier, updated_at) VALUES ('user-3', 'PRO', 'FREE', datetime('now'))").run();

    db.prepare('UPDATE profiles SET scheduled_tier = NULL WHERE id = ?').run('user-3');

    const row = db.prepare('SELECT tier, scheduled_tier FROM profiles WHERE id = ?').get('user-3') as { tier: string; scheduled_tier: string | null };
    expect(row.tier).toBe('PRO');
    expect(row.scheduled_tier).toBeNull();
  });
});
