-- Migration: P0.5 — public -> authenticated on user-scoped RLS policies
-- Date: 2026-09-17
--
-- Context:
--   Several user-scoped policies were granted TO public while their USING /
--   WITH CHECK expression requires auth.uid(). For anon callers auth.uid() is
--   NULL so the predicate never matches, which makes the policies safe today —
--   but the grant is broader than the policy contract and a single expression
--   regression would turn them into world-readable rows.
--
--   This migration narrows the ROLE only. It does not change any predicate,
--   any table, or any service_role policy. Ownership semantics are identical:
--   authenticated owners keep access, anon is denied, service_role is untouched.
--
-- Tables / policies narrowed:
--   audit_logs        "Users can insert their own audit logs"   (INSERT)
--   audit_logs        "Users can view their own audit logs"     (SELECT)
--   intelligence_events "Users see their own events"            (SELECT)
--   scan_jobs         "Users can see their own scans"           (SELECT)
--   usage_logs        "Users can view own usage"                (SELECT)
--
-- (The scan_jobs client INSERT policy is removed separately by P0.1.)

-- audit_logs -----------------------------------------------------------------

DROP POLICY IF EXISTS "Users can insert their own audit logs" ON audit_logs;
DO $$ BEGIN
  CREATE POLICY "Users can insert their own audit logs"
    ON audit_logs
    FOR INSERT
    TO authenticated
    WITH CHECK ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DROP POLICY IF EXISTS "Users can view their own audit logs" ON audit_logs;
DO $$ BEGIN
  CREATE POLICY "Users can view their own audit logs"
    ON audit_logs
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- intelligence_events --------------------------------------------------------

DROP POLICY IF EXISTS "Users see their own events" ON intelligence_events;
DO $$ BEGIN
  CREATE POLICY "Users see their own events"
    ON intelligence_events
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- scan_jobs ------------------------------------------------------------------

DROP POLICY IF EXISTS "Users can see their own scans" ON scan_jobs;
DO $$ BEGIN
  CREATE POLICY "Users can see their own scans"
    ON scan_jobs
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid())::text = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- usage_logs -----------------------------------------------------------------

DROP POLICY IF EXISTS "Users can view own usage" ON usage_logs;
DO $$ BEGIN
  CREATE POLICY "Users can view own usage"
    ON usage_logs
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
