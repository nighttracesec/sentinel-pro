import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import { purgeExpiredRaw } from '@/lib/ground_truth/retention';
import { SCAN_RUNS_DDL, SCAN_FINDINGS_DDL, PR_OUTCOMES_DDL } from '@/lib/ground_truth/schema';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-retention.db');

function createDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.exec(`
    CREATE TABLE IF NOT EXISTS finding_feedback (
      id TEXT PRIMARY KEY,
      scan_job_id TEXT,
      repo_hash TEXT,
      rule_type TEXT,
      file_path TEXT,
      verdict TEXT,
      reason TEXT,
      comment TEXT,
      owner_id TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      scan_finding_id TEXT,
      decided_at TEXT
    );
  `);
  db.exec(SCAN_RUNS_DDL);
  db.exec(SCAN_FINDINGS_DDL);
  db.exec(PR_OUTCOMES_DDL);
  return db;
}

const OLD = '2020-01-01T00:00:00.000Z';
const RECENT = new Date().toISOString();
const OLD_SQLITE = '2020-01-01 00:00:00';
const RECENT_SQLITE = new Date().toISOString().replace('T', ' ').slice(0, 19);

describe('purgeExpiredRaw (three-domain retention)', () => {
  let testDb: Database.Database;

  beforeEach(() => {
    testDb = createDb();
  });

  afterEach(() => {
    testDb.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch {}
  });

  function seed() {
    // Domain 1: scan result
    testDb.prepare('INSERT INTO scan_runs (id, repo_full_name, pr_number, head_sha, scanned_at) VALUES (?, ?, ?, ?, ?)').run('run-old', 'a/b', 1, 'old', OLD);
    testDb.prepare('INSERT INTO scan_runs (id, repo_full_name, pr_number, head_sha, scanned_at) VALUES (?, ?, ?, ?, ?)').run('run-recent', 'a/b', 2, 'new', RECENT);
    testDb.prepare('INSERT INTO scan_runs (id, repo_full_name, pr_number, head_sha, scanned_at) VALUES (?, ?, ?, ?, ?)').run('run-old-sqlitefmt', 'a/b', 3, 'old2', OLD_SQLITE);
    // findings: old run (2 findings), recent run (1), unlinked
    testDb.prepare('INSERT INTO scan_findings (id, scan_run_id, detector_id, type, severity, file_path, dedup_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run('f-old-1', 'run-old', 'd', 'X', 'HIGH', 'f.ts', 'k1', OLD);
    testDb.prepare('INSERT INTO scan_findings (id, scan_run_id, detector_id, type, severity, file_path, dedup_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run('f-old-2', 'run-old', 'd', 'Y', 'MEDIUM', 'g.ts', 'k2', OLD);
    testDb.prepare('INSERT INTO scan_findings (id, scan_run_id, detector_id, type, severity, file_path, dedup_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run('f-recent', 'run-recent', 'd', 'X', 'HIGH', 'h.ts', 'k3', RECENT);
    // Domain 2: human feedback (linked + legacy)
    testDb.prepare('INSERT INTO finding_feedback (id, verdict, created_at, scan_finding_id, decided_at) VALUES (?, ?, ?, ?, ?)').run('fb-old-linked', 'FP', OLD, 'f-old-1', OLD);
    testDb.prepare('INSERT INTO finding_feedback (id, verdict, created_at, decided_at) VALUES (?, ?, ?, ?)').run('fb-old-legacy', 'FP', OLD, OLD);
    testDb.prepare('INSERT INTO finding_feedback (id, verdict, created_at, scan_finding_id, decided_at) VALUES (?, ?, ?, ?, ?)').run('fb-recent', 'TP', RECENT, 'f-recent', RECENT);
    // Domain 2b: pr outcomes
    testDb.prepare('INSERT INTO pr_outcomes (id, repo_full_name, pr_number, outcome, reviewed_at) VALUES (?, ?, ?, ?, ?)').run('out-old', 'a/b', 1, 'MERGED', OLD);
    testDb.prepare('INSERT INTO pr_outcomes (id, repo_full_name, pr_number, outcome, reviewed_at) VALUES (?, ?, ?, ?, ?)').run('out-recent', 'a/b', 2, 'REJECTED', RECENT);
  }

  it('purges raw rows older than TTL across all three domains, keeps recent', () => {
    seed();
    const result = purgeExpiredRaw(testDb, new Date());
    expect(result.scanRuns).toBe(2);       // run-old + run-old-sqlitefmt (both formats handled)
    expect(result.scanFindings).toBe(2);   // findings of the old run only
    expect(result.feedback).toBe(2);       // old linked + old legacy
    expect(result.prOutcomes).toBe(1);     // old outcome

    expect(testDb.prepare('SELECT COUNT(*) c FROM scan_runs').get()).toEqual({ c: 1 });
    expect(testDb.prepare('SELECT COUNT(*) c FROM scan_findings').get()).toEqual({ c: 1 });
    expect(testDb.prepare('SELECT COUNT(*) c FROM finding_feedback').get()).toEqual({ c: 1 });
    expect(testDb.prepare('SELECT COUNT(*) c FROM pr_outcomes').get()).toEqual({ c: 1 });
  });

  it('keeps recent rows (no-op) and does not delete anything before TTL', () => {
    seed();
    const result = purgeExpiredRaw(testDb, new Date());
    const remainingRun = testDb.prepare('SELECT id FROM scan_runs').get() as { id: string };
    const remainingFinding = testDb.prepare('SELECT id FROM scan_findings').get() as { id: string };
    const remainingFeedback = testDb.prepare('SELECT id FROM finding_feedback').get() as { id: string };
    const remainingOutcome = testDb.prepare('SELECT id FROM pr_outcomes').get() as { id: string };
    expect(remainingRun.id).toBe('run-recent');
    expect(remainingFinding.id).toBe('f-recent');
    expect(remainingFeedback.id).toBe('fb-recent');
    expect(remainingOutcome.id).toBe('out-recent');
    expect(result.scanRuns).toBe(2);
    expect(result.scanFindings).toBe(2);
    expect(result.feedback).toBe(2);
    expect(result.prOutcomes).toBe(1);
  });

  it('honors SENTINEL_RETENTION_DAYS override', () => {
    seed();
    process.env['SENTINEL_RETENTION_DAYS'] = '99999';
    try {
      const result = purgeExpiredRaw(testDb, new Date());
      // With a huge TTL nothing is old enough, so every row survives —
      // distinct from the default 14d behavior exercised above.
      expect(result.scanRuns).toBe(0);
      expect(testDb.prepare('SELECT COUNT(*) c FROM scan_runs').get()).toEqual({ c: 3 });
    } finally {
      delete process.env['SENTINEL_RETENTION_DAYS'];
    }
  });
});
