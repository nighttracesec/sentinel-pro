-- Migration: P0.2 (commit 2) — scope repositories uniqueness by owner
-- Date: 2026-09-17
--
-- PREPARED, NOT APPLIED. This file is the Postgres side of the P0.2 schema
-- change (plan section 5). It is NOT committed yet: committing it to main
-- would apply it live via the CI `db push --include-all` step, and the plan
-- requires the code contract + cross-tenant tests to land and pass first.
-- Deploy in the schema step (commit 2) after review + the section 7 re-check.
--
-- Target:
--   UNIQUE(github_id)  ->  UNIQUE(owner_id, github_id)
--
-- Constraint name confirmed from 20260427000000_elite_schema.sql:7
-- (github_id BIGINT UNIQUE NOT NULL auto-names repositories_github_id_key).
--
-- Preconditions at apply time (plan section 5):
--   1. Code callers from plan section 3 are merged and deployed (no writer
--      writes an unowned row).
--   2. Section 7 backfill proof re-run against live:
--      owner_id IS NULL = 0, no (owner_id, github_id) duplicates.
--   3. Constraint name confirmed: repositories_github_id_key.
--
-- FKs to repositories(id) are unaffected (PK unchanged). installation_id FK
-- to app_installations(id) is unaffected. Do NOT touch MIGRATION_PHASE (stays
-- 'dual').

BEGIN;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM repositories GROUP BY owner_id, github_id HAVING count(*) > 1) THEN
    RAISE EXCEPTION 'P0.2 abort: duplicate (owner_id, github_id) rows present';
  END IF;
  IF EXISTS (SELECT 1 FROM repositories WHERE owner_id IS NULL) THEN
    RAISE EXCEPTION 'P0.2 abort: NULL owner_id rows present (App rows must be owner-resolved)';
  END IF;
END $$;

ALTER TABLE repositories DROP CONSTRAINT IF EXISTS repositories_github_id_key;
ALTER TABLE repositories ADD CONSTRAINT repositories_owner_id_github_id_key
  UNIQUE (owner_id, github_id);

COMMIT;