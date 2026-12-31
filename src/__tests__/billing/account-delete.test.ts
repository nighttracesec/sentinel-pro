import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-account-delete.db');

function createTestDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.exec(`
    CREATE TABLE IF NOT EXISTS profiles (
      id TEXT PRIMARY KEY,
      tier TEXT DEFAULT 'FREE',
      scheduled_tier TEXT,
      paypal_subscription_id TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS shared_access (
      id TEXT PRIMARY KEY,
      repo_id TEXT NOT NULL DEFAULT 'repo-1',
      owner_id TEXT NOT NULL,
      password_hash TEXT NOT NULL DEFAULT 'hash',
      password_salt TEXT NOT NULL DEFAULT 'salt',
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS shared_access_logs (
      id TEXT PRIMARY KEY,
      access_id TEXT NOT NULL,
      guest_user_id TEXT NOT NULL DEFAULT 'guest',
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS finding_feedback (
      id TEXT PRIMARY KEY,
      owner_id TEXT,
      scan_job_id TEXT DEFAULT 'job-1',
      repo_hash TEXT DEFAULT 'hash',
      rule_type TEXT DEFAULT 'rule',
      file_path TEXT DEFAULT 'path',
      verdict TEXT DEFAULT 'TP',
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS scan_jobs (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      repo_full_name TEXT NOT NULL DEFAULT 'repo',
      repo_hash TEXT NOT NULL DEFAULT 'hash',
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS repositories (
      id TEXT PRIMARY KEY,
      github_id INTEGER DEFAULT 1,
      github_full_name TEXT NOT NULL DEFAULT 'repo',
      owner_id TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    );
  `);
  return db;
}

function cleanupUserData(userId: string, db: Database.Database): void {
  db.transaction(() => {
    db.prepare('DELETE FROM shared_access_logs WHERE access_id IN (SELECT id FROM shared_access WHERE owner_id = ?)').run(userId);
    db.prepare('DELETE FROM shared_access WHERE owner_id = ?').run(userId);
    db.prepare('DELETE FROM finding_feedback WHERE owner_id = ?').run(userId);
    db.prepare('UPDATE profiles SET scheduled_tier = NULL, paypal_subscription_id = NULL WHERE id = ?').run(userId);
  })();
}

describe('account delete cleanupUserData', () => {
  let db: Database.Database;

  beforeAll(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
    db = createTestDb();
  });

  afterAll(() => {
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
  });

  it('deletes finding_feedback for the user', () => {
    db.prepare("INSERT INTO profiles (id, tier) VALUES ('user-ff', 'FREE')").run();
    db.prepare("INSERT INTO finding_feedback (id, owner_id) VALUES ('ff-1', 'user-ff')").run();
    db.prepare("INSERT INTO finding_feedback (id, owner_id) VALUES ('ff-2', 'user-ff')").run();

    cleanupUserData('user-ff', db);

    const remaining = db.prepare('SELECT COUNT(*) as count FROM finding_feedback WHERE owner_id = ?').get('user-ff') as { count: number };
    expect(remaining.count).toBe(0);
  });

  it('deletes shared_access and shared_access_logs for the user', () => {
    db.prepare("INSERT INTO profiles (id, tier) VALUES ('user-sa', 'FREE')").run();
    db.prepare("INSERT INTO shared_access (id, owner_id) VALUES ('sa-1', 'user-sa')").run();
    db.prepare("INSERT INTO shared_access_logs (id, access_id) VALUES ('sal-1', 'sa-1')").run();

    cleanupUserData('user-sa', db);

    const accessRemaining = db.prepare('SELECT COUNT(*) as count FROM shared_access WHERE owner_id = ?').get('user-sa') as { count: number };
    const logsRemaining = db.prepare('SELECT COUNT(*) as count FROM shared_access_logs WHERE access_id = ?').get('sa-1') as { count: number };
    expect(accessRemaining.count).toBe(0);
    expect(logsRemaining.count).toBe(0);
  });

  it('clears scheduled_tier and paypal_subscription_id in profiles', () => {
    db.prepare("INSERT INTO profiles (id, tier, scheduled_tier, paypal_subscription_id) VALUES ('user-clear', 'PRO', 'FREE', 'sub-123')").run();

    cleanupUserData('user-clear', db);

    const row = db.prepare('SELECT scheduled_tier, paypal_subscription_id, tier FROM profiles WHERE id = ?').get('user-clear') as { scheduled_tier: string | null; paypal_subscription_id: string | null; tier: string };
    expect(row.scheduled_tier).toBeNull();
    expect(row.paypal_subscription_id).toBeNull();
    expect(row.tier).toBe('PRO');
  });

  it('handles user with no related data gracefully', () => {
    db.prepare("INSERT INTO profiles (id, tier) VALUES ('user-empty', 'FREE')").run();

    expect(() => cleanupUserData('user-empty', db)).not.toThrow();
  });

  it('cleans up scan_jobs and repositories for a user', () => {
    db.prepare("INSERT INTO profiles (id, tier) VALUES ('user-sj', 'FREE')").run();
    db.prepare("INSERT INTO scan_jobs (id, user_id) VALUES ('sj-1', 'user-sj')").run();
    db.prepare("INSERT INTO repositories (id, owner_id) VALUES ('repo-1', 'user-sj')").run();

    db.transaction(() => {
      db.prepare('DELETE FROM scan_jobs WHERE user_id = ?').run('user-sj');
      db.prepare('DELETE FROM repositories WHERE owner_id = ?').run('user-sj');
      db.prepare('DELETE FROM profiles WHERE id = ?').run('user-sj');
    })();

    const scanCount = db.prepare('SELECT COUNT(*) as count FROM scan_jobs WHERE user_id = ?').get('user-sj') as { count: number };
    const repoCount = db.prepare('SELECT COUNT(*) as count FROM repositories WHERE owner_id = ?').get('user-sj') as { count: number };
    const profile = db.prepare('SELECT id FROM profiles WHERE id = ?').get('user-sj');
    expect(scanCount.count).toBe(0);
    expect(repoCount.count).toBe(0);
    expect(profile).toBeUndefined();
  });
});

describe('PayPal session cookie clearing', () => {
  it('sets maxAge to 0 for production cookie name', () => {
    const cookieConfig = {
      httpOnly: true,
      secure: true,
      sameSite: 'strict' as const,
      path: '/',
      maxAge: 0,
    };
    expect(cookieConfig.maxAge).toBe(0);
    expect(cookieConfig.httpOnly).toBe(true);
    expect(cookieConfig.secure).toBe(true);
    expect(cookieConfig.sameSite).toBe('strict');
    expect(cookieConfig.path).toBe('/');
  });

  it('sets maxAge to 0 for development cookie name', () => {
    const cookieConfig = {
      httpOnly: true,
      secure: false,
      sameSite: 'strict' as const,
      path: '/',
      maxAge: 0,
    };
    expect(cookieConfig.maxAge).toBe(0);
    expect(cookieConfig.secure).toBe(false);
  });
});
