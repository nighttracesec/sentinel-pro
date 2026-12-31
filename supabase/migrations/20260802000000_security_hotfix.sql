-- Security hotfix (Priority 0)
-- Date: 2026-08-02
--
-- 1. scan_cache: remove world-readable SELECT policy (USING true -> anyone could
--    dump report_json / findings / SBOM via /rest/v1/scan_cache).
-- 2. Worker RPCs (SECURITY DEFINER) were callable by anon/authenticated ->
--    revoke EXECUTE, leave only service_role (the backend/worker).

-- 1. scan_cache -------------------------------------------------------------

DROP POLICY IF EXISTS "Users can view own scan cache" ON public.scan_cache;

DROP POLICY IF EXISTS "Service role can manage scan cache" ON public.scan_cache;
CREATE POLICY "Service role can manage scan cache"
  ON public.scan_cache
  FOR ALL
  TO service_role
  USING (true)
  WITH CHECK (true);

-- 2. Restrict SECURITY DEFINER worker RPCs to service_role ------------------

REVOKE ALL ON FUNCTION public.claim_pending_job() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.claim_pending_job() FROM anon;
REVOKE ALL ON FUNCTION public.claim_pending_job() FROM authenticated;

REVOKE ALL ON FUNCTION public.heartbeat_job(p_job_id uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.heartbeat_job(p_job_id uuid) FROM anon;
REVOKE ALL ON FUNCTION public.heartbeat_job(p_job_id uuid) FROM authenticated;

REVOKE ALL ON FUNCTION public.recover_stuck_jobs() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.recover_stuck_jobs() FROM anon;
REVOKE ALL ON FUNCTION public.recover_stuck_jobs() FROM authenticated;

REVOKE ALL ON FUNCTION public.increment_usage_counter(p_user_id uuid, p_month text, p_scan_delta integer, p_api_delta integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.increment_usage_counter(p_user_id uuid, p_month text, p_scan_delta integer, p_api_delta integer) FROM anon;
REVOKE ALL ON FUNCTION public.increment_usage_counter(p_user_id uuid, p_month text, p_scan_delta integer, p_api_delta integer) FROM authenticated;

REVOKE ALL ON FUNCTION public.increment_daily_scan(p_user_id uuid, p_scan_date date) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.increment_daily_scan(p_user_id uuid, p_scan_date date) FROM anon;
REVOKE ALL ON FUNCTION public.increment_daily_scan(p_user_id uuid, p_scan_date date) FROM authenticated;
