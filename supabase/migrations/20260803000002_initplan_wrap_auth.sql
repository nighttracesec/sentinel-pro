-- Migration: Wrap bare auth.uid() in initplan subqueries across policies
-- Date: 2026-08-03
--
-- Policies that call auth.uid() directly force Postgres to evaluate the
-- JWT-decode subquery once per ROW. Wrapping the call in a SELECT turns it
-- into an uncorrelated initplan evaluated ONCE per query. Purely a
-- performance cleanup — no access semantics change. All expressions are
-- textual rewrites of the live pg_policies output (verified 2026-08-03).

-- audit_logs -----------------------------------------------------------------

DROP POLICY IF EXISTS "Users can insert their own audit logs" ON audit_logs;
DO $$ BEGIN
  CREATE POLICY "Users can insert their own audit logs"
    ON audit_logs
    FOR INSERT
    TO public
    WITH CHECK ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DROP POLICY IF EXISTS "Users can see their own audit logs" ON audit_logs;
DO $$ BEGIN
  CREATE POLICY "Users can see their own audit logs"
    ON audit_logs
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = actor_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DROP POLICY IF EXISTS "Users can view their own audit logs" ON audit_logs;
DO $$ BEGIN
  CREATE POLICY "Users can view their own audit logs"
    ON audit_logs
    FOR SELECT
    TO public
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- daily_scan_logs ------------------------------------------------------------

DROP POLICY IF EXISTS daily_scan_logs_owner_access ON daily_scan_logs;
DO $$ BEGIN
  CREATE POLICY daily_scan_logs_owner_access
    ON daily_scan_logs
    FOR ALL
    TO authenticated
    USING ((SELECT auth.uid()) = user_id)
    WITH CHECK ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- finding_feedback -----------------------------------------------------------

DROP POLICY IF EXISTS "Users can insert feedback on own scans" ON finding_feedback;
DO $$ BEGIN
  CREATE POLICY "Users can insert feedback on own scans"
    ON finding_feedback
    FOR INSERT
    TO authenticated
    WITH CHECK (EXISTS (
      SELECT 1 FROM scan_jobs
      WHERE scan_jobs.id = finding_feedback.scan_job_id
        AND scan_jobs.user_id = (SELECT auth.uid())
    ));
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DROP POLICY IF EXISTS "Users can read own feedback" ON finding_feedback;
DO $$ BEGIN
  CREATE POLICY "Users can read own feedback"
    ON finding_feedback
    FOR SELECT
    TO authenticated
    USING (EXISTS (
      SELECT 1 FROM scan_jobs
      WHERE scan_jobs.id = finding_feedback.scan_job_id
        AND scan_jobs.user_id = (SELECT auth.uid())
    ));
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- intelligence_events --------------------------------------------------------

DROP POLICY IF EXISTS "Users see their own events" ON intelligence_events;
DO $$ BEGIN
  CREATE POLICY "Users see their own events"
    ON intelligence_events
    FOR SELECT
    TO public
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- repositories ---------------------------------------------------------------

DROP POLICY IF EXISTS "Users can manage their own repositories" ON repositories;
DO $$ BEGIN
  CREATE POLICY "Users can manage their own repositories"
    ON repositories
    FOR ALL
    TO authenticated
    USING (
      (SELECT auth.uid()) = owner_id
      OR installation_id IN (
        SELECT app_installations.id FROM app_installations
        WHERE app_installations.billing_user_id = (SELECT auth.uid())
      )
    );
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- scan_jobs ------------------------------------------------------------------

DROP POLICY IF EXISTS "Users can create their own jobs" ON scan_jobs;
DO $$ BEGIN
  CREATE POLICY "Users can create their own jobs"
    ON scan_jobs
    FOR INSERT
    TO public
    WITH CHECK ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DROP POLICY IF EXISTS "Users can see their own scans" ON scan_jobs;
DO $$ BEGIN
  CREATE POLICY "Users can see their own scans"
    ON scan_jobs
    FOR SELECT
    TO public
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DROP POLICY IF EXISTS "Users can view their own scan jobs" ON scan_jobs;
DO $$ BEGIN
  CREATE POLICY "Users can view their own scan jobs"
    ON scan_jobs
    FOR SELECT
    TO authenticated
    USING (
      (SELECT auth.uid()) = user_id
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

-- usage_logs (SELECT) --------------------------------------------------------

DROP POLICY IF EXISTS "Users can view own usage" ON usage_logs;
DO $$ BEGIN
  CREATE POLICY "Users can view own usage"
    ON usage_logs
    FOR SELECT
    TO public
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
