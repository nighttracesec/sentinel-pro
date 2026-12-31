-- Migration: api_tokens on Supabase (P0-2)
-- Date: 2026-09-30
--
-- Moves API-token storage out of the local SQLite mirror for production.
-- The bearer/consumer token flow (CLI, Oracle, MCP) must not depend on getDb(),
-- which throws on Vercel (src/lib/local-db.ts), so token rows live in Postgres
-- and are accessed exclusively through the service-role client
-- (getSupabaseAdmin, src/lib/admin.ts).
--
-- Only the sha256 hex of the raw token is stored; the raw token is handed back
-- to the caller exactly once at creation (src/lib/auth/api-tokens.ts).
--
-- Column shapes intentionally mirror the existing SQLite table so the code port
-- is a straight mapping:
--   * timestamps are Unix epoch **milliseconds** (BIGINT), NOT TIMESTAMPTZ;
--   * scopes is a JSON array with the same default '["consumer"]'.
-- This migration is additive: it does NOT touch any existing table.

CREATE TABLE IF NOT EXISTS api_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    label TEXT,
    scopes JSONB NOT NULL DEFAULT '["consumer"]'::jsonb,
    expires_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    last_used_at BIGINT
);

ALTER TABLE api_tokens ENABLE ROW LEVEL SECURITY;

CREATE INDEX IF NOT EXISTS idx_api_tokens_subject ON api_tokens(subject_id);
CREATE INDEX IF NOT EXISTS idx_api_tokens_expires ON api_tokens(expires_at);

-- Auth material is server-only: it is NEVER exposed to the anon/authenticated
-- PostgREST roles, so there are deliberately NO policies for them (deny by
-- default). Every read/write goes through the service role, which bypasses RLS.
DO $$ BEGIN
  CREATE POLICY "Service role manages api tokens"
    ON api_tokens FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
