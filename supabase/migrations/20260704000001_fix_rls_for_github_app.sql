-- Fix: RLS blocks GitHub App repos and scans
--
-- Problem: GitHub App repos have no owner_id (they belong to installations).
--   GitHub App scans have user_id = 'github-app' (string, not UUID).
--   Both are invisible to authenticated users under the old policies.
--
-- Solution: Add installation-based access to both tables.
--   A user can see repos and scans linked to their installations
--   (app_installations.billing_user_id = auth.uid()).
--
-- This is additive — existing policies remain intact for manual repos/scans.
-- Future collaborators, workspace members, or org admins can be added with
-- additional OR clauses without breaking existing access.

-- ============================================================
-- 0. Ensure installation_id column exists on repositories
--    (must precede the RLS policy that references it)
-- ============================================================
ALTER TABLE repositories
  ADD COLUMN IF NOT EXISTS installation_id BIGINT REFERENCES app_installations(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_repositories_installation_id ON repositories(installation_id);

-- ============================================================
-- 1. repositories RLS
-- ============================================================

-- Drop old policy, recreate with installation-based access
DO $$ BEGIN
  DROP POLICY IF EXISTS "Users can manage their own repositories" ON repositories;
EXCEPTION
  WHEN undefined_object THEN NULL;
END $$;

CREATE POLICY "Users can manage their own repositories"
  ON repositories FOR ALL
  TO authenticated
  USING (
    auth.uid() = owner_id
    OR
    installation_id IN (
      SELECT id FROM app_installations
      WHERE billing_user_id = auth.uid()
    )
  );

-- ============================================================
-- 2. scan_jobs RLS
-- ============================================================

-- Drop the restrictive SELECT policies
DO $$ BEGIN
  DROP POLICY IF EXISTS "Users can view their own scan jobs" ON scan_jobs;
EXCEPTION
  WHEN undefined_object THEN NULL;
END $$;

DO $$ BEGIN
  DROP POLICY IF EXISTS "Users can view their own jobs" ON scan_jobs;
EXCEPTION
  WHEN undefined_object THEN NULL;
END $$;

-- Recreate with installation-based access
CREATE POLICY "Users can view their own scan jobs"
  ON scan_jobs FOR SELECT
  TO authenticated
  USING (
    auth.uid() = user_id
    OR
    installation_id IN (
      SELECT id FROM app_installations
      WHERE billing_user_id = auth.uid()
    )
    OR
    (
      repo_hash IS NOT NULL
      AND repo_hash ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      AND EXISTS (
        SELECT 1 FROM repositories
        WHERE id = repo_hash::uuid
        AND (owner_id = auth.uid() OR installation_id IN (
          SELECT id FROM app_installations WHERE billing_user_id = auth.uid()
        ))
      )
    )
  );
