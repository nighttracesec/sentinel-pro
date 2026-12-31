-- Migration: FLIP-1 FASE B — recreate scan_cache in Supabase
-- Date: 2026-09-16
-- Decision: FLIP-1 needs scan_cache persisted in Supabase for the cutover.
-- The table existed from 20260529000004 but was DROPPED by
-- 20260802000002_architecture_cleanup (it was only used via local SQLite).
--
-- Security: the original migration shipped a world-readable SELECT policy
-- ("Users can view own scan cache" USING true), which the
-- 20260802000000_security_hotfix removed. This recreation MUST NOT resurrect
-- it: only service_role (the backend/adapter) touches scan_cache. Cache
-- entries are facts, but report_json contains finding evidence and must stay
-- private to the backend.
--
-- Schema mirrors src/lib/local-db.ts scan_cache exactly (no speculative
-- columns): id/key, repo_full_name, commit_hash, pr_number, report_json,
-- created_at, UNIQUE(repo_full_name, commit_hash).

CREATE TABLE IF NOT EXISTS scan_cache (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  repo_full_name TEXT NOT NULL,
  commit_hash TEXT NOT NULL,
  pr_number INTEGER,
  report_json JSONB NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(repo_full_name, commit_hash)
);

ALTER TABLE scan_cache ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Service role can manage scan cache" ON scan_cache;
CREATE POLICY "Service role can manage scan cache"
  ON scan_cache
  FOR ALL
  TO service_role
  USING (true)
  WITH CHECK (true);

DROP POLICY IF EXISTS "Users can view own scan cache" ON scan_cache;