-- Architecture cleanup - dead tables and unused indexes
-- Date: 2026-08-02
--
-- Findings (pg_stat_user_tables + code cross-reference):
-- 1. scan_cache, shared_access, shared_access_logs are only used via local
--    SQLite (src/app/api/scan/pr/route.ts, src/lib/access-share.ts,
--    src/lib/local-db.ts). No supabase.from(...) reads or writes exist.
--    scan_cache has no FK dependencies; shared_access_logs -> shared_access
--    -> repositories (all inbound-free).
-- 2. Non-unique indexes with idx_scan = 0 on active tables. Small tables
--    (<= 17 rows) so the indexes provide no benefit. UNIQUE indexes and
--    used indexes (idx_daily_scan_logs_user_date, idx_ip_blocks_ip, etc.)
--    are intentionally kept.

-- 1. Dead tables (drop children first) --------------------------------------

DROP TABLE IF EXISTS public.shared_access_logs;
DROP TABLE IF EXISTS public.shared_access;
DROP TABLE IF EXISTS public.scan_cache;

-- 2. Unused indexes on active tables ----------------------------------------

DROP INDEX IF EXISTS public.idx_profiles_scheduled;
DROP INDEX IF EXISTS public.idx_profiles_paypal_sub_id;

DROP INDEX IF EXISTS public.idx_repositories_installation_id;

DROP INDEX IF EXISTS public.idx_audit_logs_user_id;
DROP INDEX IF EXISTS public.idx_audit_logs_resource;

DROP INDEX IF EXISTS public.idx_events_category;
DROP INDEX IF EXISTS public.idx_events_hash;
DROP INDEX IF EXISTS public.idx_events_user_time;
DROP INDEX IF EXISTS public.idx_intelligence_events_user;

DROP INDEX IF EXISTS public.idx_scan_jobs_priority;
DROP INDEX IF EXISTS public.idx_scan_jobs_claimed_until;
