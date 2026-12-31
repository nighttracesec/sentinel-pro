-- Migration: usage_logs service-role policy — bind to the role, not auth.role()
-- Date: 2026-08-03
--
-- TO public USING (auth.role() = 'service_role') evaluates an RLS check on the
-- public role for every query and leaves a bare auth.role() (initplan leak).
-- Bind the policy directly to service_role with USING (true).

DROP POLICY IF EXISTS "Service role can manage usage" ON usage_logs;

DO $$ BEGIN
  CREATE POLICY "Service role can manage usage"
    ON usage_logs
    FOR ALL
    TO service_role
    USING (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
