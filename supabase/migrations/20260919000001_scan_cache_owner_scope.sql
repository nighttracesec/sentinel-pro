-- Migration: F1 (security audit 2026-09-19) — tenant-scope the scan_cache key.
--
-- The original schema was keyed UNIQUE(repo_full_name, commit_hash) GLOBALLY:
-- which tenant scanned first won the row, a second tenant scanning the same
-- repo+commit overwrote it, and (without RLS SELECT for end users) the backend
-- could serve tenant B's cached analysis to tenant A. The cached report_json
-- embeds per-tenant analysis (differential, enhanced, correlation), so the
-- key must be per-owner (AGENTS.md: "Cache Facts, Not Trust Decisions").
--
-- Kept service_role-only (existing policies untouched).

ALTER TABLE scan_cache ADD COLUMN IF NOT EXISTS owner_id TEXT;

ALTER TABLE scan_cache DROP CONSTRAINT IF EXISTS scan_cache_repo_full_name_commit_hash_key;
ALTER TABLE scan_cache
  ADD CONSTRAINT scan_cache_repo_full_name_commit_hash_owner_key
  UNIQUE (repo_full_name, commit_hash, owner_id);

CREATE INDEX IF NOT EXISTS idx_scan_cache_owner ON scan_cache(owner_id);