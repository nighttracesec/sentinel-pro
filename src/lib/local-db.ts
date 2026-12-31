import type Database from 'better-sqlite3';
import path from 'path';
import os from 'os';
import fs from 'fs';
import crypto from 'crypto';

type SqliteConstructor = new (filename: string) => Database.Database;

let dbCtor: SqliteConstructor | null = null;

/**
 * Load better-sqlite3 lazily instead of importing it at module top-level.
 *
 * The package ships a native binary that Turbopack cannot externalize into
 * Vercel serverless functions — a static `import` made every route that
 * touched @/lib/local-db crash at module-evaluation time
 * ("Failed to load external module better-sqlite3-<hash>", 500 on
 * /api/health, /api/cron/downgrades, /api/cron/subscription-reconciliation).
 * Loading it on demand means the module graph no longer evaluates the native
 * binary; on Vercel we intentionally disable the SQLite mirror (it is an
 * operational cache — Supabase is the authority, see AGENTS.md/ADR-0011), and
 * on native-capable runtimes (Render worker, CLI, local dev) it loads normally.
 */
function loadDatabase(): SqliteConstructor {
  if (dbCtor) return dbCtor;
  if (process.env.VERCEL === '1') {
    throw new Error(
      '[local-db] better-sqlite3 (native) is disabled on Vercel serverless. ' +
        'The SQLite mirror is an operational cache; Supabase is the authority.',
    );
  }
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const loaded = require('better-sqlite3') as unknown;
  dbCtor = (loaded as { default?: SqliteConstructor }).default ?? (loaded as SqliteConstructor);
  return dbCtor;
}

/**
 * ⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️
 * ⚠️  THIS DATABASE IS AN OPERATIONAL CACHE.                           ⚠️
 * ⚠️  DO NOT USE AS SOURCE OF TRUTH.                                   ⚠️
 * ⚠️                                                                   ⚠️
 * ⚠️  Local SQLite NEVER decides:                                      ⚠️
 * ⚠️    - permissions                                                 ⚠️
 * ⚠️    - billing                                                     ⚠️
 * ⚠️    - ownership                                                   ⚠️
 * ⚠️                                                                   ⚠️
 * ⚠️  It only accelerates reads and stores offline contracts. The      ⚠️
 * ⚠️  authority is always Supabase (profiles / repositories) or the    ⚠️
 * ⚠️  GitHub token scopes. Reading tier/ownership from here for an     ⚠️
 * ⚠️  authorization decision is a violation of ADR-0011.               ⚠️
 * ⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️⚠️
 */

function getDbDir(): string {
  const home = os.homedir();
  const homeDir = path.join(home, '.sentinel');
  try {
    if (!fs.existsSync(homeDir)) fs.mkdirSync(homeDir, { recursive: true, mode: 0o700 });
    const testFile = path.join(homeDir, '.write-test');
    fs.writeFileSync(testFile, '');
    fs.unlinkSync(testFile);
    return homeDir;
  } catch {
    const tmpDir = path.join('/tmp', 'sentinel-db');
    if (!fs.existsSync(tmpDir)) fs.mkdirSync(tmpDir, { recursive: true, mode: 0o700 });
    return tmpDir;
  }
}

const DB_DIR = getDbDir();
const DB_PATH = path.join(DB_DIR, 'web.db');

let db: Database.Database | null = null;

export function getDb(): Database.Database {
  if (db) return db;
  
  const isNew = !fs.existsSync(DB_PATH);
  db = new (loadDatabase())(DB_PATH);
  
  if (isNew) {
    try {
      fs.chmodSync(DB_PATH, 0o600);
    } catch {
      // chmodSync might fail on some Windows configurations, ignore gracefully
    }
  }

  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  initSchema(db);
  return db;
}

export function closeDb(): void {
  if (db) { db.close(); db = null; }
}

function initSchema(database: Database.Database): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS repositories (
      id TEXT PRIMARY KEY,
      github_id INTEGER,
      github_full_name TEXT NOT NULL,
      owner_id TEXT,
      visibility TEXT DEFAULT 'PUBLIC',
      baseline_risk REAL DEFAULT 0,
      baseline_breakdown TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(owner_id, github_id)
    );

    CREATE TABLE IF NOT EXISTS profiles (
      id TEXT PRIMARY KEY,
      tier TEXT DEFAULT 'FREE' CHECK(tier IN ('FREE', 'PRO', 'PRO_QUANTUM', 'ENTERPRISE')),
      paypal_subscription_id TEXT,
      subscription_start TEXT,
      subscription_end TEXT,
      scheduled_tier TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS scan_jobs (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      repo_full_name TEXT NOT NULL,
      repo_hash TEXT NOT NULL,
      pr_number INTEGER,
      pr_commit_sha TEXT,
      installation_id INTEGER,
      dedup_key TEXT UNIQUE,
      scan_priority TEXT DEFAULT 'P2',
      scan_type TEXT DEFAULT 'PR',
      status TEXT DEFAULT 'PENDING',
      metadata TEXT DEFAULT '{}',
      is_pinned INTEGER DEFAULT 0,
      user_note TEXT DEFAULT '',
      deleted_at TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES profiles(id)
    );

    CREATE TABLE IF NOT EXISTS scan_logs (
      id TEXT PRIMARY KEY,
      repo_id TEXT,
      event_type TEXT NOT NULL,
      risk_level INTEGER DEFAULT 0,
      description TEXT,
      evidence_metadata TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (repo_id) REFERENCES repositories(id)
    );

    CREATE TABLE IF NOT EXISTS finding_feedback (
      id TEXT PRIMARY KEY,
      scan_job_id TEXT,
      repo_hash TEXT,
      rule_type TEXT,
      file_path TEXT,
      verdict TEXT CHECK(verdict IN ('TP', 'FP', 'TN', 'FN', 'UNKNOWN', 'IGNORED')),
      reason TEXT,
      comment TEXT,
      owner_id TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (scan_job_id) REFERENCES scan_jobs(id),
      FOREIGN KEY (owner_id) REFERENCES profiles(id)
    );

    CREATE TABLE IF NOT EXISTS webhook_events (
      id TEXT PRIMARY KEY,
      processed_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL,
      action TEXT NOT NULL,
      resource_type TEXT NOT NULL CHECK(resource_type IN ('REPO', 'SCAN', 'AUTH', 'CONFIG', 'BILLING', 'PAYPAL_EVENT', 'SYSTEM')),
      resource_id TEXT NOT NULL,
      metadata TEXT DEFAULT '{}',
      ip_address TEXT DEFAULT 'unknown',
      user_agent TEXT DEFAULT 'unknown',
      integrity_hash TEXT,
      previous_hash TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_scan_jobs_user_id ON scan_jobs(user_id);
    CREATE INDEX IF NOT EXISTS idx_repositories_owner_id ON repositories(owner_id);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);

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

    CREATE TABLE IF NOT EXISTS scan_cache (
      id TEXT PRIMARY KEY,
      repo_full_name TEXT NOT NULL,
      commit_hash TEXT NOT NULL,
      pr_number INTEGER,
      owner_id TEXT,
      report_json TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(repo_full_name, commit_hash, owner_id)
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

    CREATE TABLE IF NOT EXISTS scan_runs (
      id TEXT PRIMARY KEY,
      repo_full_name TEXT NOT NULL,
      repo_hash TEXT,
      pr_number INTEGER NOT NULL,
      pr_title TEXT,
      branch TEXT,
      head_sha TEXT,
      author_login TEXT,
      languages TEXT NOT NULL DEFAULT '[]',
      frameworks TEXT NOT NULL DEFAULT '[]',
      files_changed INTEGER DEFAULT 0,
      loc_added INTEGER DEFAULT 0,
      loc_deleted INTEGER DEFAULT 0,
      scanner_version TEXT,
      engine_version INTEGER DEFAULT 2,
      duration_ms INTEGER DEFAULT 0,
      findings_total INTEGER DEFAULT 0,
      verdict TEXT CHECK(verdict IN ('PASS','REVIEW','BLOCK','INCONCLUSIVE')),
      scan_degraded INTEGER DEFAULT 0,
      scanned_at TEXT DEFAULT (datetime('now')),
      UNIQUE(repo_full_name, pr_number, head_sha)
    );

    CREATE TABLE IF NOT EXISTS scan_findings (
      id TEXT PRIMARY KEY,
      scan_run_id TEXT NOT NULL,
      detector_id TEXT NOT NULL,
      type TEXT NOT NULL,
      severity TEXT NOT NULL,
      risk_level INTEGER DEFAULT 0,
      file_path TEXT NOT NULL,
      line_number INTEGER DEFAULT 0,
      category TEXT,
      origin TEXT,
      analysis_type TEXT,
      snippet_hash TEXT,
      dedup_key TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (scan_run_id) REFERENCES scan_runs(id),
      UNIQUE(scan_run_id, dedup_key)
    );

    CREATE TABLE IF NOT EXISTS pr_outcomes (
      id TEXT PRIMARY KEY,
      repo_full_name TEXT NOT NULL,
      pr_number INTEGER NOT NULL,
      head_sha TEXT,
      outcome TEXT NOT NULL CHECK(outcome IN ('MERGED', 'REJECTED', 'CLOSED')),
      reviewer TEXT,
      reviewed_at TEXT DEFAULT (datetime('now')),
      review_duration_ms INTEGER DEFAULT 0
    );
  `);

  try {
    database.exec("ALTER TABLE finding_feedback ADD CONSTRAINT finding_feedback_verdict_check CHECK(verdict IN ('TP', 'FP', 'TN', 'FN', 'UNKNOWN', 'IGNORED'))");
  } catch {
    // SQLite does not support ALTER TABLE ADD CONSTRAINT.
    // Existing databases created before this migration will lack CHECK constraints.
    // To apply constraints on existing DBs, dump and recreate the database.
  }

  try {
    database.exec("ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_resource_type_check CHECK(resource_type IN ('REPO', 'SCAN', 'AUTH', 'CONFIG', 'BILLING', 'PAYPAL_EVENT', 'SYSTEM'))");
  } catch {
    // Same as above — constraint only applies to newly created tables.
  }

  // Ground truth migration: extend finding_feedback with decision timing + linkage
  try { database.exec("ALTER TABLE finding_feedback ADD COLUMN scan_finding_id TEXT"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE finding_feedback ADD COLUMN decided_at TEXT"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE finding_feedback ADD COLUMN time_to_decide_ms INTEGER"); } catch { /* column may already exist */ }
  try { database.exec("CREATE INDEX IF NOT EXISTS idx_finding_feedback_finding ON finding_feedback(scan_finding_id)"); } catch { /* no-op */ }

  // Release drift migrations: CREATE TABLE IF NOT EXISTS never alters tables that
  // shipped before a column existed, so every column added after first release must
  // be backfilled here for pre-existing databases. Without these, scan_runs lacks
  // `verdict`/`scan_degraded` (breaks calibration ingest), finding_feedback lacks
  // `owner_id` (breaks the scan_job_id feedback path), and scan_jobs lacks the
  // PR/app/priority columns used by the webhook + worker.
  try { database.exec("ALTER TABLE scan_runs ADD COLUMN verdict TEXT"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE scan_runs ADD COLUMN scan_degraded INTEGER DEFAULT 0"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE finding_feedback ADD COLUMN owner_id TEXT"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE scan_jobs ADD COLUMN pr_commit_sha TEXT"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE scan_jobs ADD COLUMN installation_id INTEGER"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE scan_jobs ADD COLUMN dedup_key TEXT"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE scan_jobs ADD COLUMN scan_priority TEXT DEFAULT 'P2'"); } catch { /* column may already exist */ }

  database.exec(`
    CREATE INDEX IF NOT EXISTS idx_scan_runs_repo_pr ON scan_runs(repo_full_name, pr_number);
    CREATE INDEX IF NOT EXISTS idx_scan_findings_run ON scan_findings(scan_run_id);
    CREATE INDEX IF NOT EXISTS idx_scan_findings_detector ON scan_findings(detector_id);
    CREATE INDEX IF NOT EXISTS idx_pr_outcomes_repo_pr ON pr_outcomes(repo_full_name, pr_number);
  `);

  database.exec(`
    CREATE TABLE IF NOT EXISTS shared_access (
      id TEXT PRIMARY KEY,
      repo_id TEXT NOT NULL,
      owner_id TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      expires_at TEXT,
      is_active INTEGER DEFAULT 1,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (repo_id) REFERENCES repositories(id) ON DELETE CASCADE,
      FOREIGN KEY (owner_id) REFERENCES profiles(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS shared_access_logs (
      id TEXT PRIMARY KEY,
      access_id TEXT NOT NULL,
      guest_user_id TEXT NOT NULL,
      guest_name TEXT,
      guest_avatar TEXT,
      ip_address TEXT,
      last_active_at TEXT,
      last_login_at TEXT DEFAULT (datetime('now')),
      failed_attempts INTEGER DEFAULT 0,
      locked_until TEXT,
      is_online INTEGER DEFAULT 0,
      created_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (access_id) REFERENCES shared_access(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_shared_access_owner ON shared_access(owner_id);
    CREATE INDEX IF NOT EXISTS idx_shared_access_logs_guest ON shared_access_logs(guest_user_id);
    CREATE INDEX IF NOT EXISTS idx_shared_access_logs_access ON shared_access_logs(access_id);
  `);

  // Migration: Add activity tracking columns (SQLite ALTER TABLE is additive-only)
  try { database.exec("ALTER TABLE shared_access_logs ADD COLUMN last_action TEXT DEFAULT ''"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE shared_access_logs ADD COLUMN last_action_at TEXT"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE shared_access_logs ADD COLUMN total_views INTEGER DEFAULT 0"); } catch { /* column may already exist */ }

  // WAF ip_blocks table
  database.exec(`
    CREATE TABLE IF NOT EXISTS ip_blocks (
      ip TEXT PRIMARY KEY,
      violations INTEGER NOT NULL DEFAULT 1,
      blocked_until INTEGER,
      last_violation INTEGER NOT NULL,
      reason TEXT,
      created_at TEXT DEFAULT (datetime('now'))
    )
  `);

  // Security Contracts table
  database.exec(`
    CREATE TABLE IF NOT EXISTS security_contracts (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      repo_full_name TEXT,
      rules TEXT NOT NULL DEFAULT '{}',
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES profiles(id),
      UNIQUE(user_id, repo_full_name)
    );

    CREATE INDEX IF NOT EXISTS idx_security_contracts_user ON security_contracts(user_id);
  `);

  // Dependency Reputation Cache (registry manifest intelligence)
  database.exec(`
    CREATE TABLE IF NOT EXISTS package_reputation (
      package_name TEXT NOT NULL,
      version TEXT NOT NULL,
      manifest_hash TEXT NOT NULL DEFAULT '',
      alerts_json TEXT NOT NULL DEFAULT '[]',
      deltas_json TEXT NOT NULL DEFAULT '[]',
      previous_version TEXT,
      checked_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(package_name, version)
    );

    CREATE INDEX IF NOT EXISTS idx_package_reputation_pkg ON package_reputation(package_name);
  `);

  // Content-Intelligence Cache (identity-based, signed registry verdicts)
  database.exec(`
    CREATE TABLE IF NOT EXISTS content_intel (
      content_id TEXT PRIMARY KEY,
      record_json TEXT NOT NULL,
      state TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );
  `);

  // Content-Intel evidence pool (N3.1 Intelligence Evidence Layer) — one row
  // per unique observation for a content identity. Dedupe key is
  // (content_id, evidence_fingerprint, state). The canonical verdict in
  // `content_intel` is a derived view; this pool is the collective memory.
  // Seeded from existing unverified records by content_intel_evidence.ts.
  database.exec(`
    CREATE TABLE IF NOT EXISTS content_intel_evidence (
      content_id TEXT NOT NULL,
      evidence_fingerprint TEXT NOT NULL,
      state TEXT NOT NULL,
      risk TEXT NOT NULL,
      scanner_version TEXT NOT NULL,
      contributor_hash TEXT NOT NULL,
      first_seen_at INTEGER NOT NULL,
      count INTEGER NOT NULL DEFAULT 1,
      evidence_json TEXT NOT NULL,
      PRIMARY KEY (content_id, evidence_fingerprint, state)
    );

    CREATE TABLE IF NOT EXISTS content_intel_evidence_migration (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      ran_at INTEGER NOT NULL
    );
  `);

  // Content-Intel telemetry (daily counter buckets, Fase 2.8)
  database.exec(`
    CREATE TABLE IF NOT EXISTS content_intel_stats (
      day TEXT PRIMARY KEY,
      stats_json TEXT NOT NULL
    );
  `);

  // Content-Intel lookup telemetry (read-only intelligence API lookups)
  database.exec(`
    CREATE TABLE IF NOT EXISTS intel_lookup_stats (
      day TEXT PRIMARY KEY,
      stats_json TEXT NOT NULL
    );
  `);

  // Remote-scan telemetry (manifest scans via the /api/scan/remote endpoint)
  database.exec(`
    CREATE TABLE IF NOT EXISTS remote_scan_stats (
      day TEXT PRIMARY KEY,
      stats_json TEXT NOT NULL
    );
  `);

  // User settings table
  database.exec(`
    CREATE TABLE IF NOT EXISTS user_settings (
      user_id TEXT PRIMARY KEY,
      settings TEXT NOT NULL DEFAULT '{}',
      created_at TEXT DEFAULT (datetime('now')),
      updated_at TEXT DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES profiles(id)
    )
  `);

  // API tokens for non-browser clients (CLI, Oracle). Only the sha256 hash of the
  // raw token is stored — the raw token is handed back exactly once at creation.
  database.exec(`
    CREATE TABLE IF NOT EXISTS api_tokens (
      id TEXT PRIMARY KEY,
      subject_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      label TEXT,
      scopes TEXT NOT NULL DEFAULT '["consumer"]',
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER
    )
  `);

  // Investigation gateway session budget (INV-19): per-token usage ledger so an
  // agent/MCP caller cannot reset its limits by re-issuing requests. This is an
  // OPERATIONAL counter keyed to a valid api_tokens row — it never authorizes
  // anything on its own; a revoked/expired token makes the row inert.
  database.exec(`
    CREATE TABLE IF NOT EXISTS investigation_sessions (
      token_id TEXT PRIMARY KEY,
      operations_used INTEGER NOT NULL DEFAULT 0,
      results_used INTEGER NOT NULL DEFAULT 0,
      bytes_used INTEGER NOT NULL DEFAULT 0,
      sensitive_queries_used INTEGER NOT NULL DEFAULT 0,
      updated_at INTEGER NOT NULL
    )
  `);

  try { database.exec("ALTER TABLE usage_logs ADD COLUMN machine_name TEXT DEFAULT 'unknown-machine'"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE usage_logs ADD COLUMN client_ip TEXT"); } catch { /* column may already exist */ }
  try { database.exec("ALTER TABLE usage_logs ADD COLUMN module TEXT DEFAULT 'cloud'"); } catch { /* column may already exist */ }
  database.exec(`
    CREATE TABLE IF NOT EXISTS machine_activity_events (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      group_id TEXT,
      machine_name TEXT NOT NULL,
      client_ip TEXT,
      module TEXT NOT NULL DEFAULT 'cloud',
      event_type TEXT NOT NULL DEFAULT 'api',
      resource TEXT,
      api_calls INTEGER NOT NULL DEFAULT 1,
      metadata TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_machine_activity_events_user_created ON machine_activity_events(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_machine_activity_events_group_created ON machine_activity_events(group_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_machine_activity_events_machine ON machine_activity_events(machine_name);
  `);

  migrateRepositoriesCompositeKey(database);
  migrateScanCacheOwnerCompositeKey(database);
}

/**
 * F1 (security audit 2026-09-19) — one-time SQLite mirror rebuild.
 *
 * The original scan_cache was keyed `UNIQUE(repo_full_name, commit_hash)`
 * GLOBALLY, so tenant B's scan of the same repo+commit overwrote tenant A's
 * row and an unauthenticated-by-tenant cache read served tenant B's analysis
 * to tenant A. Cache entries embed per-tenant analysis (differential,
 * enhanced, correlation), so the key must be scoped per owner (AGENTS.md:
 * "Cache Facts, Not Trust Decisions"). SQLite cannot `ALTER TABLE ADD
 * UNIQUE`, so we rebuild the table with the composite key
 * `UNIQUE(repo_full_name, commit_hash, owner_id)`, guarded by
 * `PRAGMA user_version` (exactly once per DB file).
 */
function migrateScanCacheOwnerCompositeKey(database: Database.Database): void {
  const version = database.pragma('user_version', { simple: true }) as number;
  if (version >= 3) return;

  let isLegacy = false;
  try {
    const row = database.prepare(
      "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'scan_cache'",
    ).get() as { sql: string } | undefined;
    isLegacy = !!row
      && /UNIQUE\s*\(\s*repo_full_name\s*,\s*commit_hash\s*\)/i.test(row.sql)
      && !/owner_id/i.test(row.sql);
  } catch {
    isLegacy = false;
  }

  if (!isLegacy) {
    database.pragma('user_version = 3');
    return;
  }

  database.pragma('foreign_keys = OFF');
  database.exec(`
    BEGIN;
    CREATE TABLE scan_cache_new (
      id TEXT PRIMARY KEY,
      repo_full_name TEXT NOT NULL,
      commit_hash TEXT NOT NULL,
      pr_number INTEGER,
      owner_id TEXT,
      report_json TEXT NOT NULL,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(repo_full_name, commit_hash, owner_id)
    );
    INSERT INTO scan_cache_new (id, repo_full_name, commit_hash, pr_number, owner_id, report_json, created_at)
      SELECT id, repo_full_name, commit_hash, pr_number, NULL, report_json, created_at FROM scan_cache;
    DROP TABLE scan_cache;
    ALTER TABLE scan_cache_new RENAME TO scan_cache;
    CREATE INDEX IF NOT EXISTS idx_scan_cache_owner ON scan_cache(owner_id);
    COMMIT;
  `);
  database.pragma('foreign_key_check');
  database.pragma('foreign_keys = ON');
  database.pragma('user_version = 3');
}

/**
 * P0.2 (commit 2) — one-time SQLite mirror rebuild.
 *
 * SQLite cannot `ALTER TABLE ADD UNIQUE`, so switching the mirror from the
 * column-level `github_id INTEGER UNIQUE` to the composite
 * `UNIQUE(owner_id, github_id)` requires a table rebuild (plan section 6).
 * Guarded by `PRAGMA user_version` so it runs exactly once per DB file;
 * fresh databases get the composite key directly from `initSchema` and are
 * skipped here. Dependent FKs (`scan_logs.repo_id`,
 * `shared_access.repo_id`) reference the table by name, so DROP + RENAME
 * keeps them valid (SQLite rewrites REFERENCES to the renamed table).
 */
function migrateRepositoriesCompositeKey(database: Database.Database): void {
  const version = database.pragma('user_version', { simple: true }) as number;
  if (version >= 2) return;

  let isLegacy = false;
  try {
    const row = database.prepare(
      "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'repositories'",
    ).get() as { sql: string } | undefined;
    isLegacy = !!row
      && /github_id\s+INTEGER\s+UNIQUE/i.test(row.sql)
      && !/UNIQUE\s*\(\s*owner_id\s*,\s*github_id\s*\)/i.test(row.sql);
  } catch {
    isLegacy = false;
  }

  if (!isLegacy) {
    database.pragma('user_version = 2');
    return;
  }

  database.pragma('foreign_keys = OFF');
  database.exec(`
    BEGIN;
    CREATE TABLE repositories_new (
      id TEXT PRIMARY KEY,
      github_id INTEGER,
      github_full_name TEXT NOT NULL,
      owner_id TEXT,
      visibility TEXT DEFAULT 'PUBLIC',
      baseline_risk REAL DEFAULT 0,
      baseline_breakdown TEXT,
      created_at TEXT DEFAULT (datetime('now')),
      UNIQUE(owner_id, github_id)
    );
    INSERT INTO repositories_new (id, github_id, github_full_name, owner_id, visibility, baseline_risk, baseline_breakdown, created_at)
      SELECT id, github_id, github_full_name, owner_id, visibility, baseline_risk, baseline_breakdown, created_at FROM repositories;
    DROP TABLE repositories;
    ALTER TABLE repositories_new RENAME TO repositories;
    CREATE INDEX IF NOT EXISTS idx_repositories_owner_id ON repositories(owner_id);
    COMMIT;
  `);
  database.pragma('foreign_key_check');
  database.pragma('foreign_keys = ON');
  database.pragma('user_version = 2');
}

export function randomId(): string {
  return crypto.randomBytes(12).toString('hex');
}
