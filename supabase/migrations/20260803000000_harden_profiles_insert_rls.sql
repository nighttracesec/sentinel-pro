-- Migration: Harden profiles INSERT RLS — new rows must be tier='FREE'
-- Date: 2026-08-03
--
-- The previous INSERT policy (WITH CHECK (auth.uid() = id)) allowed an
-- authenticated client (anon key) to insert a profile row with any tier,
-- self-granting ENTERPRISE. Tier changes must flow through server-side
-- billing routes, which use the service_role key (bypasses RLS).
--
-- auth.uid() is wrapped in a subquery (initplan) so it is evaluated once.

DROP POLICY IF EXISTS "Users can insert own profile" ON profiles;

DO $$ BEGIN
  CREATE POLICY "Users can insert own profile"
    ON profiles
    FOR INSERT
    TO authenticated
    WITH CHECK ((SELECT auth.uid()) = id AND tier = 'FREE');
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DROP POLICY IF EXISTS "Users can read own profile" ON profiles;

DO $$ BEGIN
  CREATE POLICY "Users can read own profile"
    ON profiles
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
