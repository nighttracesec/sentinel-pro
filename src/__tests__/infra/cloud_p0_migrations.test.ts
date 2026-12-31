import fs from 'fs';
import path from 'path';
import { describe, it, expect } from 'vitest';

const MIGRATIONS = path.join(process.cwd(), 'supabase', 'migrations');
  const read = (file: string) => fs.readFileSync(path.join(MIGRATIONS, file), 'utf8');
  
  /** Strip `--` line comments so assertions test statements, not prose. */
  const stripSqlComments = (sql: string) =>
    sql
      .replace(/\r/g, '')
      .split('\n')
      .map((line) => line.replace(/--.*$/, ''))
      .join('\n');
  
  /**
   * Concatenate every Next.js route handler under src/app/api.
   *
   * Used to assert that a dangerous database function has no HTTP caller. The
   * check is deliberately textual and whole-tree: it is a tripwire for the next
   * person who wires one up, not a proof of runtime reachability.
   */
  function collectRouteSources(): string {
    const root = path.join(process.cwd(), 'src', 'app', 'api');
    const out: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name === 'route.ts' || entry.name === 'route.tsx') {
          out.push(fs.readFileSync(full, 'utf8'));
        }
      }
    };
    if (fs.existsSync(root)) walk(root);
    return out.join('\n');
  }

const API_TOKENS = read('20260930000000_create_api_tokens.sql');
const REPO_SCANS = read('20260930000001_create_repository_scans.sql');
const BUCKET = read('20260930000002_repository_scan_uploads_bucket.sql');
const SESSIONS = read('20260930000003_create_investigation_sessions.sql');
  const HARDEN = read('20261005000000_harden_repository_scans.sql');
  const RATE_LIMIT = read('20261006000000_atomic_rate_limit.sql');

describe('P0-2 api_tokens migration', () => {
  it('creates the token table with a unique token hash', () => {
    expect(API_TOKENS).toMatch(/CREATE TABLE IF NOT EXISTS api_tokens/);
    expect(API_TOKENS).toMatch(/token_hash TEXT NOT NULL UNIQUE/);
  });

  it('stores only hashes and is service-role only (no auth.uid policies)', () => {
    expect(API_TOKENS).toContain('ENABLE ROW LEVEL SECURITY');
    expect(API_TOKENS).not.toContain('auth.uid()');
    expect(API_TOKENS).toContain('TO service_role');
  });

  it('does not create or alter any other table', () => {
    expect(API_TOKENS).not.toMatch(/ALTER TABLE (?!api_tokens)/);
  });
});

describe('P0-3 repository_scans migration', () => {
  it('uses exactly the five allowed states', () => {
    expect(REPO_SCANS).toMatch(
      /CREATE TYPE repository_scan_status AS ENUM \(\s*'PENDING', 'PROCESSING', 'COMPLETED', 'FAILED', 'CANCELLED'\s*\)/
    );
    expect(REPO_SCANS).not.toMatch(/'(QUEUED|RUNNING|SUCCEEDED)'/);
  });

  it('does not touch the frozen scan_jobs table', () => {
    const sql = REPO_SCANS.split('\n')
      .filter((line) => !line.trimStart().startsWith('--'))
      .join('\n');
    expect(sql).not.toMatch(/\bscan_jobs\b/);
  });

  it('claims with SKIP LOCKED and a 2-minute lease token', () => {
    expect(REPO_SCANS).toContain('FOR UPDATE SKIP LOCKED');
    expect(REPO_SCANS).toContain("INTERVAL '2 minutes'");
    expect(REPO_SCANS).toContain('worker_lease');
  });

  it('guards terminal writes on the lease token', () => {
    expect(REPO_SCANS).toMatch(/worker_lease IS NOT DISTINCT FROM p_lease/);
  });

  it('defines the required RPCs', () => {
    for (const fn of [
      'claim_repository_scan',
      'heartbeat_repository_scan',
      'complete_repository_scan',
      'cancel_repository_scan',
      'recover_stuck_repository_scans',
    ]) {
      expect(REPO_SCANS).toContain(`FUNCTION ${fn}`);
    }
  });

  it('clears the archive key on terminal transitions', () => {
    const complete = REPO_SCANS.slice(REPO_SCANS.indexOf('complete_repository_scan'));
    expect(complete).toMatch(/archive_key = NULL/);
    expect(REPO_SCANS).toMatch(/archive_expires_at = NULL/);
  });
});

describe('P0-7 hardening migration (repository-scan RPCs + Realtime)', () => {
    // Every one of these functions is SECURITY DEFINER, so Postgres grants
    // EXECUTE to PUBLIC by default and PostgREST exposes them at
    // /rest/v1/rpc/<name>. The anon key ships in the browser bundle, so before
    // this migration any anonymous script could steal a lease and forge the
    // verdict a tenant reads.
    const FUNCTIONS: [string, string][] = [
      ['claim_repository_scan', 'public.claim_repository_scan()'],
      ['heartbeat_repository_scan', 'public.heartbeat_repository_scan(p_scan_id UUID, p_lease TEXT)'],
      [
        'complete_repository_scan',
        'public.complete_repository_scan(p_scan_id UUID, p_lease TEXT, p_status TEXT, p_result JSONB, p_error TEXT)',
      ],
      ['cancel_repository_scan', 'public.cancel_repository_scan(p_scan_id UUID, p_owner_id TEXT)'],
      ['recover_stuck_repository_scans', 'public.recover_stuck_repository_scans()'],
    ];
  
    it('revokes every scan RPC from PUBLIC, anon and authenticated', () => {
      for (const [, signature] of FUNCTIONS) {
        for (const role of ['PUBLIC', 'anon', 'authenticated']) {
          expect(HARDEN).toContain(`REVOKE ALL ON FUNCTION ${signature} FROM ${role};`);
        }
      }
    });
  
    it('grants execution to service_role only', () => {
      for (const [, signature] of FUNCTIONS) {
        expect(HARDEN).toContain(`GRANT EXECUTE ON FUNCTION ${signature} TO service_role;`);
      }
      // A grant to anything else reopens the hole.
      expect(HARDEN).not.toMatch(/GRANT EXECUTE ON FUNCTION public\.\w*repository_scan\w*\([^)]*\) TO (?!service_role)/);
    });
  
    it('publishes repository_scans without recreating the publication', () => {
      const sql = stripSqlComments(HARDEN);
      expect(sql).toContain('ADD TABLE public.repository_scans');
      // The earlier scan_jobs migration DROPs and recreates supabase_realtime,
      // which silently unpublishes every table added since. Re-running that
      // here would remove scan_jobs and intelligence_events.
      expect(sql).not.toMatch(/DROP PUBLICATION/);
      expect(sql).not.toMatch(/CREATE PUBLICATION/);
    });
  
    it('refuses to run if supabase_realtime is missing rather than recreating it', () => {
      expect(HARDEN).toMatch(/RAISE EXCEPTION 'supabase_realtime publication is missing/);
    });
  });
  
  describe('cancel_repository_scan ownership contract', () => {
    // The function matches on the owner_id its caller supplies, so it cannot
    // verify identity: owner_id is a bearer subject, not auth.uid(). Before this
    // migration the function was executable by anon, which made "pass the
    // victim's owner_id" sufficient to cancel any tenant's scan. There is
    // deliberately no HTTP route calling it, so this test pins that: if someone
    // wires one up, they must verify ownership in the handler from the
    // authenticated principal and never forward a client-supplied owner.
    const routes = collectRouteSources();
  
    it('is not reachable from any API route', () => {
      expect(routes).not.toContain('cancel_repository_scan');
    });
  
    it('leaves ownership enforcement to the caller, by design', () => {
      const start = REPO_SCANS.indexOf('FUNCTION cancel_repository_scan');
      expect(start).toBeGreaterThan(-1);
      const cancel = REPO_SCANS.slice(start, start + 1200);
      expect(cancel).toMatch(/AND owner_id = p_owner_id/);
      expect(cancel).not.toContain('auth.uid()');
    });
  });
  
  describe('atomic rate limit migration', () => {
    const sql = () => stripSqlComments(RATE_LIMIT);
  
    it('keeps the sliding window exact under concurrency', () => {
      // Count-then-insert is not atomic on its own: concurrent callers would each
      // read limit-1 and each insert. The advisory lock is what makes the
      // ceiling real, and it must be transaction-scoped so COMMIT releases it.
      expect(sql()).toMatch(/pg_advisory_xact_lock\(hashtextextended\('ratelimit:' \|\| p_key, 0\)\)/);
    });
  
    it('denies rather than allows when the limit is unset or non-positive', () => {
      // An unset limit must never widen into an unlimited window.
      expect(sql()).toMatch(/p_limit IS NULL OR p_limit <= 0 THEN[\s\S]*?'allowed', false/);
    });
  
    it('bounds the table so a hot subject cannot grow it without limit', () => {
      expect(sql()).toMatch(/hit_at <= v_cutoff/);
      expect(sql()).toMatch(/purge_expired_rate_limit_events/);
    });
  
    it('locks the rate-limit RPCs away from anonymous callers', () => {
      // Left open, anyone could saturate a victim's window -- a denial of
      // service against that subject's quota, delivered with one request.
      for (const signature of [
        'public.consume_rate_limit(TEXT, INTEGER, INTEGER)',
        'public.purge_expired_rate_limit_events(INTEGER)',
      ]) {
        for (const role of ['PUBLIC', 'anon', 'authenticated']) {
          expect(RATE_LIMIT).toContain(`REVOKE ALL ON FUNCTION ${signature} FROM ${role};`);
        }
        expect(RATE_LIMIT).toContain(`GRANT EXECUTE ON FUNCTION ${signature} TO service_role;`);
      }
    });
  
    it('keeps the events table service-role only', () => {
      expect(RATE_LIMIT).toMatch(/ALTER TABLE public\.rate_limit_events ENABLE ROW LEVEL SECURITY/);
      expect(RATE_LIMIT).toMatch(/ON public\.rate_limit_events FOR ALL\s+TO service_role/);
    });
  
    it('does not recreate or drop any publication', () => {
      expect(sql()).not.toMatch(/PUBLICATION/);
    });
  });
  
  describe('P0-4 uploads bucket migration', () => {
  it('is a private bucket sized to the extractor compressed cap', () => {
    expect(BUCKET).toContain("'repository-scan-uploads'");
    expect(BUCKET).toMatch(/false,\s*26214400,/);
  });
});

describe('P0-2b investigation_sessions migration', () => {
  it('keys the ledger by token id and stores only counters', () => {
    expect(SESSIONS).toMatch(/CREATE TABLE IF NOT EXISTS investigation_sessions/);
    expect(SESSIONS).toMatch(/token_id TEXT PRIMARY KEY/);
    for (const counter of [
      'operations_used',
      'results_used',
      'bytes_used',
      'sensitive_queries_used',
      'updated_at',
    ]) {
      expect(SESSIONS).toContain(counter);
    }
  });

  it('authorizes nothing: no scopes, subject, plan or entitlement column', () => {
    // The ledger is an operational counter. Authorization lives in api_tokens.
    for (const forbidden of ['scopes', 'subject_id', 'plan', 'entitle', 'capabilit']) {
      expect(SESSIONS).not.toMatch(new RegExp(`^\\s*${forbidden}\\b`, 'im'));
    }
  });

  it('persists no limits: the code remains the single source of truth', () => {
    // Limits are passed in per call so DEFAULT_SESSION_LIMITS cannot drift.
    for (const forbidden of ['max_operations ', 'max_results ', 'max_bytes ', 'limit']) {
      expect(SESSIONS).not.toMatch(new RegExp(`^\\s*${forbidden}`, 'im'));
    }
  });

  it('is service-role only and never exposed to anon/authenticated', () => {
    expect(SESSIONS).toContain('ENABLE ROW LEVEL SECURITY');
    expect(SESSIONS).not.toContain('auth.uid()');
    expect(SESSIONS).toContain('TO service_role');
    // Deny by default: the only policy is the service-role one.
    const policies = SESSIONS.match(/CREATE POLICY/gi) ?? [];
    expect(policies).toHaveLength(1);
    expect(SESSIONS).not.toMatch(/TO (anon|authenticated)/i);
  });

  it('guards the save in one atomic conditional upsert, not a read-then-write', () => {
    expect(SESSIONS).toContain('CREATE OR REPLACE FUNCTION save_investigation_session');
    // Single statement with an ON CONFLICT ... WHERE guard: a racing caller
    // cannot walk the counters back into budget.
    expect(SESSIONS).toMatch(/INSERT INTO investigation_sessions[\s\S]*ON CONFLICT \(token_id\) DO UPDATE SET[\s\S]*WHERE[\s\S]*investigation_sessions\.operations_used <= p_max_operations/);
    for (const limit of [
      'p_max_operations',
      'p_max_results',
      'p_max_bytes',
      'p_max_sensitive_queries',
    ]) {
      expect(SESSIONS).toContain(limit);
    }
  });

  it('locks the RPC down to a fixed search_path', () => {
    expect(SESSIONS).toMatch(/SECURITY DEFINER/);
    expect(SESSIONS).toMatch(/SET search_path = public/);
  });

  it('is additive: it creates only its own table and never alters api_tokens', () => {
    // The only ALTER allowed is enabling RLS on its own new table.
    const altered = SESSIONS.match(/ALTER TABLE\s+(\w+)/gi) ?? [];
    expect(altered).toHaveLength(1);
    expect(SESSIONS).toMatch(/ALTER TABLE investigation_sessions ENABLE ROW LEVEL SECURITY/);
    expect(SESSIONS).not.toMatch(/ALTER TABLE api_tokens/);
    // No column may be added to or dropped from any pre-existing table.
    expect(SESSIONS).not.toMatch(/ALTER TABLE api_tokens/i);
    // No second token table may ever appear.
    expect(SESSIONS).not.toMatch(/CREATE TABLE[^;]*api_tokens/i);
  });

  it('keeps a revoked token ledger inert by not cascading a destructive write', () => {
    // No FK to api_tokens: revocation deletes the token row, and the ledger must
    // not cascade that into a destructive write on the counters.
    expect(SESSIONS).not.toMatch(/REFERENCES\s+api_tokens/i);
    expect(SESSIONS).not.toMatch(/ON DELETE CASCADE/i);
  });
});
