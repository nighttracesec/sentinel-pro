-- Cleanup (Priority 1) - safe, non-behavioral changes
-- Date: 2026-08-02
--
-- 1. Duplicate index on intelligence_events (idx_events_repo == idx_intelligence_events_repo)
-- 2. Mutable search_path on trigger functions (advisors lint 0011)
-- 3. Exact-duplicate permissive RLS policies (roles {authenticated} fully covered
--    by the {public} twin - no behavior change)

-- 1. Duplicate index --------------------------------------------------------

DROP INDEX IF EXISTS public.idx_intelligence_events_repo;

-- 2. Pin search_path on trigger functions -----------------------------------

CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $function$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION public.notify_ip_block()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $function$
BEGIN
  IF NEW.blocked_until IS NOT NULL THEN
    PERFORM pg_notify('ip_blocked', json_build_object('ip', NEW.ip, 'violations', NEW.violations, 'blocked_until', NEW.blocked_until)::text);
  END IF;
  RETURN NEW;
END;
$function$;

-- 3. Redundant RLS policies (exact duplicates) ------------------------------

DROP POLICY IF EXISTS "users can view own scan_jobs" ON public.scan_jobs;
DROP POLICY IF EXISTS "Users can view their own intelligence events" ON public.intelligence_events;
