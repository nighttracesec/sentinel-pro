-- Migration: Fix finding_feedback RLS — scope reads to own scans
-- Date: 2026-05-27
-- Context: Previous policy allowed any authenticated user to SELECT all feedback.
--          New policy restricts SELECT to feedback on scan_jobs owned by the user.

-- Remove overly permissive policies
DROP POLICY IF EXISTS "Enable read access for all users" ON finding_feedback;
DROP POLICY IF EXISTS "Enable insert for authenticated users" ON finding_feedback;

-- Allow SELECT only if the feedback's scan_job_id is owned by the current user
DO $$ BEGIN
  CREATE POLICY "Users can read own feedback"
    ON finding_feedback
    FOR SELECT
    TO authenticated
    USING (
      EXISTS (
        SELECT 1 FROM scan_jobs
        WHERE scan_jobs.id = finding_feedback.scan_job_id
        AND scan_jobs.user_id = auth.uid()
      )
    );
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Allow INSERT — any authenticated user can insert, but the app-layer
-- now verifies scan_job ownership before inserting (see forensics/feedback/route.ts)
DO $$ BEGIN
  CREATE POLICY "Users can insert feedback on own scans"
    ON finding_feedback
    FOR INSERT
    TO authenticated
    WITH CHECK (
      EXISTS (
        SELECT 1 FROM scan_jobs
        WHERE scan_jobs.id = finding_feedback.scan_job_id
        AND scan_jobs.user_id = auth.uid()
      )
    );
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- No UPDATE or DELETE policies — feedback is immutable once created
