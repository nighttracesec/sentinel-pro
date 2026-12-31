-- Read-only admin role for the /cloud operational intelligence skill.
--
-- Background: the /cloud skill currently authenticates to PostgREST with the
-- SUPABASE_SERVICE_ROLE_KEY, which carries write power (full table access,
-- bypasses RLS). For an audit/analytics-only workflow the service key is
-- over-privileged. This migration adds a least-privilege role:
--
--   * sentinel_readonly      -> nologin, SELECT-only on public schema
--                               (tables + sequences, incl. future ones)
--   * BYPASSRLS              -> admin metrics must see rows RLS would otherwise
--                               hide (profiles, scan_jobs, usage_logs). The role
--                               is still strictly read-only; BYPASSRLS grants no
--                               write capability on its own.
--   * No USAGE on auth schema -> metrics surface emails via public.profiles,
--                               never auth.users directly.
--
-- The mint script (scripts/admin/mint_readonly_token.ts) issues a JWT whose
-- `role` claim is `sentinel_readonly`, signed with SUPABASE_JWT_SECRET, usable
-- as `SUPABASE_READONLY_KEY` by the skill.
--
-- Application to production requires the owner (Supabase SQL editor / supabase
-- db push). Rolling back: DROP OWNED BY sentinel_readonly; DROP ROLE sentinel_readonly;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_readonly') THEN
    CREATE ROLE sentinel_readonly NOLOGIN BYPASSRLS;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO sentinel_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sentinel_readonly;
GRANT SELECT, USAGE ON ALL SEQUENCES IN SCHEMA public TO sentinel_readonly;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO sentinel_readonly;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, USAGE ON SEQUENCES TO sentinel_readonly;

-- PostgREST needs to resolve this role via SET ROLE; nologin roles are fine.
COMMENT ON ROLE sentinel_readonly IS 'SELECT-only admin role for /cloud metrics (minted JWT role, see scripts/admin/mint_readonly_token.ts).';
