-- Drop dead scan_logs table (orphaned feature)
-- Date: 2026-08-02
--
-- scan_logs has never been written via Supabase (worker persists to local
-- SQLite only, packages/worker/core/lib/db.js). Its only reader, the
-- dashboard/forensics/[id] page, is orphaned (no code links to it) and
-- always returned "Signal Not Found". The real forensics flow writes to
-- scan_jobs via /api/forensics/analyze. No inbound FKs reference scan_logs
-- (its FK repository_id -> repositories.id is dropped with the table).

DROP TABLE IF EXISTS public.scan_logs;
