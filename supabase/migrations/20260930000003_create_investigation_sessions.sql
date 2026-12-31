-- Migration: investigation_sessions on Supabase (INV-19, P0-2b)
-- Date: 2026-09-30
--
-- The investigation gateway binds its session budget to the TOKEN, not to the
-- request, so an agent/MCP caller cannot reset its limits by re-issuing requests.
-- Until this migration the ledger lived only in the local SQLite mirror
-- (src/lib/local-db.ts), which is disabled on Vercel, so a hosted bearer caller
-- had no cross-request budget at all.
--
-- This table is an OPERATIONAL COUNTER ledger keyed by the api_tokens row id
-- (20260930000000_create_api_tokens.sql). It authorizes NOTHING by itself:
--   * there is no `scopes`, `subject_id`, plan or entitlement column;
--   * a caller is authorized only by validateApiToken() resolving the token id;
--   * a revoked/expired token deletes/ignores the row, leaving it inert;
--   * limits are NOT persisted here — DEFAULT_SESSION_LIMITS
--     (src/lib/investigation/session.ts) stays the single source of truth, and
--     the caller passes them in on every write.
--
-- Additive: it creates one new table plus one RPC. It does NOT touch or extend
-- api_tokens, scan_jobs or any existing table.

CREATE TABLE IF NOT EXISTS investigation_sessions (
    token_id TEXT PRIMARY KEY,
    operations_used BIGINT NOT NULL DEFAULT 0,
    results_used BIGINT NOT NULL DEFAULT 0,
    bytes_used BIGINT NOT NULL DEFAULT 0,
    sensitive_queries_used BIGINT NOT NULL DEFAULT 0,
    updated_at BIGINT NOT NULL
);

ALTER TABLE investigation_sessions ENABLE ROW LEVEL SECURITY;

-- Hot path is load-by-token_id (the PK already covers it). The counters are
-- swept by operational tooling, not queried by subject, so no secondary index.
-- NOTE: deliberately NO foreign key to api_tokens. The ledger must survive the
-- deletion of a revoked token without cascading a destructive write, and the
-- authoritative token check already happened in the request path.

-- The ledger is server-only: it is NEVER exposed to the anon/authenticated
-- PostgREST roles, so there are deliberately NO policies for them (deny by
-- default). Every read/write goes through the service role, which bypasses RLS.
DO $$ BEGIN
  CREATE POLICY "Service role manages investigation sessions"
    ON investigation_sessions FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- RPC: mirror of the SQLite upsert in src/lib/investigation/session_store.ts.
--
--   INSERT ... ON CONFLICT (token_id) DO UPDATE ... WHERE <existing row within limits>
--
-- The DO UPDATE guard is the important part: once a stored row is at or past a
-- limit, later writes are silently dropped, so a racing/replaying caller cannot
-- use a late save to walk the counters back into budget. Doing it in one
-- statement keeps that guard atomic (a read-then-write from the API would race
-- between two requests using the same token).
--
-- Returns TRUE when the row was inserted/updated, FALSE when the guard rejected
-- the write. Callers ignore the boolean — the budget enforcement happens on the
-- next load — but it makes the behavior observable for verification SQL.
CREATE OR REPLACE FUNCTION save_investigation_session(
    p_token_id TEXT,
    p_operations_used BIGINT,
    p_results_used BIGINT,
    p_bytes_used BIGINT,
    p_sensitive_queries_used BIGINT,
    p_updated_at BIGINT,
    p_max_operations BIGINT,
    p_max_results BIGINT,
    p_max_bytes BIGINT,
    p_max_sensitive_queries BIGINT
)
RETURNS BOOLEAN
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_written BOOLEAN := FALSE;
BEGIN
  INSERT INTO investigation_sessions (
      token_id,
      operations_used,
      results_used,
      bytes_used,
      sensitive_queries_used,
      updated_at
  )
  VALUES (
      p_token_id,
      p_operations_used,
      p_results_used,
      p_bytes_used,
      p_sensitive_queries_used,
      p_updated_at
  )
  ON CONFLICT (token_id) DO UPDATE SET
      operations_used = EXCLUDED.operations_used,
      results_used = EXCLUDED.results_used,
      bytes_used = EXCLUDED.bytes_used,
      sensitive_queries_used = EXCLUDED.sensitive_queries_used,
      updated_at = EXCLUDED.updated_at
  WHERE investigation_sessions.operations_used <= p_max_operations
    AND investigation_sessions.results_used <= p_max_results
    AND investigation_sessions.bytes_used <= p_max_bytes
    AND investigation_sessions.sensitive_queries_used <= p_max_sensitive_queries;

  v_written := FOUND;
  RETURN v_written;
END;
$$;
