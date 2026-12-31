-- Verification for P0-2 / P0-2b / P0-3 / P0-4 (prepare-only: run when DB access exists)
-- Date: 2026-09-30
--
-- DO NOT apply live from CI. Run against a scratch/staging database after
-- applying migrations 20260930000000..000003.
--
-- Usage:
--   psql "$SUPABASE_DB_URL" -f scripts/verify-cloud-p0-2-3-4.sql
--
-- Structural checks must all report OK. The behavioral block runs inside a
-- transaction that is ROLLED BACK, so it leaves no rows behind.

\set ON_ERROR_STOP on

-- ---------------------------------------------------------------- structure --
DO $$
DECLARE
  missing text[] := ARRAY[]::text[];
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'repository_scan_status') THEN
    missing := missing || 'enum repository_scan_status';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM information_schema.tables
                 WHERE table_schema = 'public' AND table_name = 'api_tokens') THEN
    missing := missing || 'table api_tokens';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM information_schema.tables
                 WHERE table_schema = 'public' AND table_name = 'repository_scans') THEN
    missing := missing || 'table repository_scans';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_indexes
                 WHERE schemaname = 'public' AND indexname = 'idx_repository_scans_pending') THEN
    missing := missing || 'index idx_repository_scans_pending';
  END IF;

  -- P0-2b: investigation_sessions table and its atomic save RPC.
  IF NOT EXISTS (SELECT 1 FROM information_schema.tables
                 WHERE table_schema = 'public' AND table_name = 'investigation_sessions') THEN
    missing := missing || 'table investigation_sessions';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_proc p
                 JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'public'
                   AND p.proname = 'save_investigation_session') THEN
    missing := missing || 'function save_investigation_session';
  END IF;

  IF array_length(missing, 1) > 0 THEN
    RAISE EXCEPTION 'P0 structure check FAILED: %', array_to_string(missing, ', ');
  END IF;
  RAISE NOTICE 'P0 structure check OK';
END $$;

-- Exact status set (no QUEUED/RUNNING/SUCCEEDED).
DO $$
DECLARE
  vals text;
BEGIN
  SELECT string_agg(enumlabel, ',' ORDER BY enumsortorder)
  INTO vals
  FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid
  WHERE t.typname = 'repository_scan_status';

  IF vals IS DISTINCT FROM 'PENDING,PROCESSING,COMPLETED,FAILED,CANCELLED' THEN
    RAISE EXCEPTION 'repository_scan_status mismatch: %', vals;
  END IF;
  RAISE NOTICE 'repository_scan_status OK (%)', vals;
END $$;

-- Required RPCs.
DO $$
DECLARE
  fns text[] := ARRAY[
    'claim_repository_scan', 'heartbeat_repository_scan',
    'complete_repository_scan', 'cancel_repository_scan',
    'recover_stuck_repository_scans'
  ];
  f text;
BEGIN
  FOREACH f IN ARRAY fns LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_proc WHERE proname = f) THEN
      RAISE EXCEPTION 'missing RPC %', f;
    END IF;
  END LOOP;
  RAISE NOTICE 'repository_scans RPCs OK';
END $$;

-- Private bucket.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM storage.buckets
    WHERE id = 'repository-scan-uploads' AND public = false
      AND file_size_limit = 26214400
  ) THEN
    RAISE EXCEPTION 'storage bucket repository-scan-uploads not configured';
  END IF;
  RAISE NOTICE 'storage bucket OK';
END $$;

-- --------------------------------------------------------------- behavior --
BEGIN;

INSERT INTO repository_scans (owner_id, source, repo_label, archive_key)
VALUES ('verify-owner', 'upload', 'verify/repo', 'verify/key.tar.gz');

DO $$
DECLARE
  claimed jsonb;
  lease text;
  ok boolean;
  key text;
BEGIN
  claimed := claim_repository_scan();
  IF claimed IS NULL OR claimed->>'status' <> 'PROCESSING' THEN
    RAISE EXCEPTION 'claim_repository_scan did not return PROCESSING';
  END IF;

  lease := claimed->>'worker_lease';
  IF lease IS NULL THEN
    RAISE EXCEPTION 'claim did not mint worker_lease';
  END IF;

  ok := heartbeat_repository_scan((claimed->>'id')::uuid, lease);
  IF ok IS NOT TRUE THEN
    RAISE EXCEPTION 'heartbeat with correct lease failed';
  END IF;

  -- Wrong lease must not be able to complete.
  ok := complete_repository_scan((claimed->>'id')::uuid, 'stale-lease', 'COMPLETED', '{}'::jsonb, NULL);
  IF ok IS NOT FALSE THEN
    RAISE EXCEPTION 'stale lease completed a scan';
  END IF;

  ok := complete_repository_scan((claimed->>'id')::uuid, lease, 'COMPLETED', '{"ok":true}'::jsonb, NULL);
  IF ok IS NOT TRUE THEN
    RAISE EXCEPTION 'valid lease failed to complete';
  END IF;

  key := cancel_repository_scan((claimed->>'id')::uuid, 'verify-owner');
  IF key IS NOT NULL THEN
    RAISE EXCEPTION 'cancel of COMPLETED row should not return a key';
  END IF;

  RAISE NOTICE 'repository_scans behavior OK';
END $$;

-- --------------------------------------------------- P0-2b investigation_sessions --
-- The ledger authorizes nothing; it is a counter keyed by token id. What must
-- hold is the atomic guard: once a stored counter is past a limit, a late save
-- is DROPPED rather than allowed to reset the counters.
DO $$
DECLARE
  ok boolean;
  ops bigint;
BEGIN
  -- First write inserts.
  ok := save_investigation_session(
    'verify-token', 1, 1, 1, 1, 1700000000000,
    50, 500, 1000000, 10);
  IF ok IS NOT TRUE THEN
    RAISE EXCEPTION 'first session save did not insert';
  END IF;

  -- In-budget write updates.
  ok := save_investigation_session(
    'verify-token', 2, 2, 2, 2, 1700000000001,
    50, 500, 1000000, 10);
  IF ok IS NOT TRUE THEN
    RAISE EXCEPTION 'in-budget session save was rejected';
  END IF;

  SELECT operations_used INTO ops FROM investigation_sessions WHERE token_id = 'verify-token';
  IF ops <> 2 THEN
    RAISE EXCEPTION 'in-budget save did not update (operations_used=%)', ops;
  END IF;

  -- A replay that tries to walk the counters back must be dropped: the stored
  -- row is already over the sensitive-query limit.
  ok := save_investigation_session(
    'verify-token', 1, 1, 1, 0, 1700000000002,
    50, 500, 1000000, 0);
  IF ok IS NOT FALSE THEN
    RAISE EXCEPTION 'over-limit replay was accepted — guard is broken';
  END IF;

  SELECT sensitive_queries_used INTO ops FROM investigation_sessions WHERE token_id = 'verify-token';
  IF ops <> 2 THEN
    RAISE EXCEPTION 'over-limit replay mutated the ledger (sensitive_queries_used=%)', ops;
  END IF;

  RAISE NOTICE 'investigation_sessions guard OK';
END $$;

-- The ledger must never be reachable by anon/authenticated.
DO $$
DECLARE
  n int;
BEGIN
  SELECT count(*) INTO n
  FROM pg_policies p
  JOIN information_schema.tables t ON t.table_name = p.tablename
  WHERE t.table_schema = 'public'
    AND p.tablename = 'investigation_sessions'
    AND (p.roles::text LIKE '%anon%' OR p.roles::text LIKE '%authenticated%');
  IF n <> 0 THEN
    RAISE EXCEPTION 'investigation_sessions is exposed to anon/authenticated';
  END IF;
  RAISE NOTICE 'investigation_sessions RLS OK';
END $$;

ROLLBACK;

\echo 'P0-2/P0-2b/P0-3/P0-4 verification complete'
