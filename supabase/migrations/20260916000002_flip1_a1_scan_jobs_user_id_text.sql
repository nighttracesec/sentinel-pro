-- Migration: FLIP-1 FASE A1 — scan_jobs.user_id uuid -> text
-- Date: 2026-09-16
-- Decision: resolve blocking semantic difference #2 from FLIP1-CONTRACT-AUDIT.json.
-- The GitHub App webhook and the RPC cancel_and_create_scan_job write
-- user_id='github-app' (GITHUB_APP_SCAN_OWNER), but the live column was
-- UUID NOT NULL, so every webhook scan INSERT failed with 22P02.
-- Postgres refuses ALTER COLUMN TYPE while dependent policies exist, so every
-- policy referencing scan_jobs.user_id is dropped first and recreated after
-- the type change with auth.uid()::text comparisons.

-- 1) Drop every policy that depends on scan_jobs.user_id (scan_jobs + finding_feedback).

DROP POLICY IF EXISTS "Service role can manage all scan jobs" ON scan_jobs;
DROP POLICY IF EXISTS "Users can view their own jobs" ON scan_jobs;
DROP POLICY IF EXISTS "Users can create their own jobs" ON scan_jobs;
DROP POLICY IF EXISTS "Users can see their own scans" ON scan_jobs;
DROP POLICY IF EXISTS "Users can view their own scan jobs" ON scan_jobs;
DROP POLICY IF EXISTS "Users can insert feedback on own scans" ON finding_feedback;
DROP POLICY IF EXISTS "Users can read own feedback" ON finding_feedback;

-- 2) Drop FK defensively (no constraint exists live; the 20260519 FK was
--    skipped because the table already existed).
DO $$ BEGIN
  ALTER TABLE scan_jobs
    DROP CONSTRAINT IF EXISTS scan_jobs_user_id_fkey;
EXCEPTION
  WHEN others THEN NULL;
END $$;

-- 3) Change the column type.
ALTER TABLE scan_jobs ALTER COLUMN user_id TYPE TEXT USING user_id::text;

-- 4) Recreate all RLS policies on scan_jobs (column is now text).

DO $$ BEGIN
  CREATE POLICY "Service role can manage all scan jobs"
    ON scan_jobs FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Legacy policy from 20260427010000; recreated cast-compatible.
DO $$ BEGIN
  CREATE POLICY "Users can view their own jobs"
    ON scan_jobs
    FOR SELECT
    TO public
    USING ((SELECT auth.uid())::text = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  CREATE POLICY "Users can create their own jobs"
    ON scan_jobs
    FOR INSERT
    TO public
    WITH CHECK ((SELECT auth.uid())::text = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  CREATE POLICY "Users can see their own scans"
    ON scan_jobs
    FOR SELECT
    TO public
    USING ((SELECT auth.uid())::text = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  CREATE POLICY "Users can view their own scan jobs"
    ON scan_jobs
    FOR SELECT
    TO authenticated
    USING (
      (SELECT auth.uid())::text = user_id
      OR installation_id IN (
        SELECT app_installations.id FROM app_installations
        WHERE app_installations.billing_user_id = (SELECT auth.uid())
      )
      OR (
        repo_hash IS NOT NULL
        AND repo_hash ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text
        AND EXISTS (
          SELECT 1 FROM repositories
          WHERE repositories.id = (scan_jobs.repo_hash)::uuid
            AND (
              repositories.owner_id = (SELECT auth.uid())
              OR repositories.installation_id IN (
                SELECT app_installations.id FROM app_installations
                WHERE app_installations.billing_user_id = (SELECT auth.uid())
              )
            )
        )
      )
    );
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- 5) finding_feedback policies join scan_jobs.user_id; cast keeps matching.
DO $$ BEGIN
  CREATE POLICY "Users can insert feedback on own scans"
    ON finding_feedback
    FOR INSERT
    TO authenticated
    WITH CHECK (EXISTS (
      SELECT 1 FROM scan_jobs
      WHERE scan_jobs.id = finding_feedback.scan_job_id
        AND scan_jobs.user_id = (SELECT auth.uid())::text
    ));
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  CREATE POLICY "Users can read own feedback"
    ON finding_feedback
    FOR SELECT
    TO authenticated
    USING (EXISTS (
      SELECT 1 FROM scan_jobs
      WHERE scan_jobs.id = finding_feedback.scan_job_id
        AND scan_jobs.user_id = (SELECT auth.uid())::text
    ));
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;