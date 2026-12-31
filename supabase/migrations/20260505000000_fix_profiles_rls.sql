-- Migration: Fix Profiles RLS — block client-side tier upgrades
-- Date: 2026-05-05
-- Context: Tier changes must go through /api/billing/upgrade (service_role).
--          Client-side RLS should not allow direct UPDATE of profiles.

-- Remove the old permissive policy that allowed ALL operations
DROP POLICY IF EXISTS "Users can manage their own profile" ON profiles;

-- Allow SELECT (users can read their own profile)
DO $$ BEGIN
  CREATE POLICY "Users can read own profile"
    ON profiles
    FOR SELECT
    TO authenticated
    USING (auth.uid() = id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Allow INSERT (onboarding creates the profile row)
DO $$ BEGIN
  CREATE POLICY "Users can insert own profile"
    ON profiles
    FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- NOTE: UPDATE and DELETE are intentionally omitted.
-- Tier upgrades are performed server-side via /api/billing/upgrade
-- which uses the service_role key (bypasses RLS).
-- Profile metadata (username, email) can be updated in a future migration
-- if a dedicated profile settings page is added.
