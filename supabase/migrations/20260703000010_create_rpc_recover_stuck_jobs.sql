-- Migration: Recover stuck PROCESSING jobs (heartbeat-based)
-- Date: 2026-07-03
--
-- Recovers jobs that were left in PROCESSING state by crashed workers.
-- Uses heartbeat_at from metadata when available; falls back to updated_at
-- for jobs claimed before heartbeat was introduced.
--
-- Run this periodically (e.g., every 60s via pg_cron or a scheduled function).

CREATE OR REPLACE FUNCTION recover_stuck_jobs()
RETURNS INTEGER
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_count INTEGER;
BEGIN
  UPDATE scan_jobs
  SET
    status = 'PENDING',
    metadata = jsonb_set(
      COALESCE(metadata, '{}'::jsonb),
      '{retry_count}',
      to_jsonb(COALESCE((metadata->>'retry_count')::INT, 0) + 1)
    ),
    updated_at = NOW()
  WHERE id = ANY(
    ARRAY(
      SELECT id
      FROM scan_jobs
      WHERE status = 'PROCESSING'
        AND (
          (metadata ? 'heartbeat_at' AND (metadata->>'heartbeat_at')::timestamptz < NOW() - INTERVAL '2 minutes')
          OR
          (NOT metadata ? 'heartbeat_at' AND updated_at < NOW() - INTERVAL '5 minutes')
        )
      FOR UPDATE SKIP LOCKED
      LIMIT 100
    )
  );

  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;
