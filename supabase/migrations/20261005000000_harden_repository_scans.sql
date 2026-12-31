-- Harden the hosted repository-scan queue.
--
-- Two defects are fixed here.
--
-- 1. Every function below is SECURITY DEFINER, and Postgres grants EXECUTE to
--    PUBLIC by default, which PostgREST exposes at /rest/v1/rpc/<name>. The
--    anon key ships in the browser bundle (NEXT_PUBLIC_SUPABASE_ANON_KEY), so
--    before this migration an anonymous script could call:
--      - claim_repository_scan()      -> steal any tenant's scan + lease
--      - complete_repository_scan()   -> forge the verdict the victim reads
--      - cancel_repository_scan()     -> cancel any tenant's scan
--      - recover_stuck_repository_scans() -> reset live PROCESSING rows
--    This mirrors the existing REVOKE pattern in
--    20260802000000_security_hotfix.sql; only service_role (API + worker) may
--    execute these.
--
-- 2. repository_scans was never added to the supabase_realtime publication, so
--    the worker's postgres_changes subscription reported SUBSCRIBED and then
--    never received a single INSERT. Queuing was effectively dead: only the
--    boot-time drain could pick work up, and a Render free-tier worker sleeps
--    through it. scan_jobs and intelligence_events are in the publication;
--    this adds the third queue table.
--
-- NOTE: this migration deliberately does NOT recreate the publication. The
-- earlier 20260427010000_add_scan_jobs.sql does
-- `DROP PUBLICATION IF EXISTS supabase_realtime; CREATE PUBLICATION ...`,
-- which silently unpublishes every table added since. Re-running that here
-- would remove scan_jobs and intelligence_events. Add the table only.

-- ---------------------------------------------------------------------------
-- 1. Revoke RPC execution from every non-worker role
-- ---------------------------------------------------------------------------

REVOKE ALL ON FUNCTION public.claim_repository_scan() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.claim_repository_scan() FROM anon;
REVOKE ALL ON FUNCTION public.claim_repository_scan() FROM authenticated;

REVOKE ALL ON FUNCTION public.heartbeat_repository_scan(p_scan_id UUID, p_lease TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.heartbeat_repository_scan(p_scan_id UUID, p_lease TEXT) FROM anon;
REVOKE ALL ON FUNCTION public.heartbeat_repository_scan(p_scan_id UUID, p_lease TEXT) FROM authenticated;

REVOKE ALL ON FUNCTION public.complete_repository_scan(p_scan_id UUID, p_lease TEXT, p_status TEXT, p_result JSONB, p_error TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.complete_repository_scan(p_scan_id UUID, p_lease TEXT, p_status TEXT, p_result JSONB, p_error TEXT) FROM anon;
REVOKE ALL ON FUNCTION public.complete_repository_scan(p_scan_id UUID, p_lease TEXT, p_status TEXT, p_result JSONB, p_error TEXT) FROM authenticated;

REVOKE ALL ON FUNCTION public.cancel_repository_scan(p_scan_id UUID, p_owner_id TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.cancel_repository_scan(p_scan_id UUID, p_owner_id TEXT) FROM anon;
REVOKE ALL ON FUNCTION public.cancel_repository_scan(p_scan_id UUID, p_owner_id TEXT) FROM authenticated;

REVOKE ALL ON FUNCTION public.recover_stuck_repository_scans() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.recover_stuck_repository_scans() FROM anon;
REVOKE ALL ON FUNCTION public.recover_stuck_repository_scans() FROM authenticated;

-- service_role is the only role the API route and the Render worker use.
GRANT EXECUTE ON FUNCTION public.claim_repository_scan() TO service_role;
GRANT EXECUTE ON FUNCTION public.heartbeat_repository_scan(p_scan_id UUID, p_lease TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.complete_repository_scan(p_scan_id UUID, p_lease TEXT, p_status TEXT, p_result JSONB, p_error TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.cancel_repository_scan(p_scan_id UUID, p_owner_id TEXT) TO service_role;
GRANT EXECUTE ON FUNCTION public.recover_stuck_repository_scans() TO service_role;

-- ---------------------------------------------------------------------------
-- 2. Publish repository_scans so the worker's Realtime listener can fire
-- ---------------------------------------------------------------------------

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'supabase_realtime') THEN
    RAISE EXCEPTION 'supabase_realtime publication is missing; refusing to create it because that would drop existing table memberships';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_publication_tables
    WHERE pubname = 'supabase_realtime'
      AND schemaname = 'public'
      AND tablename = 'repository_scans'
  ) THEN
    ALTER PUBLICATION supabase_realtime ADD TABLE public.repository_scans;
    RAISE NOTICE 'added public.repository_scans to supabase_realtime';
  ELSE
    RAISE NOTICE 'public.repository_scans already in supabase_realtime';
  END IF;
END $$;