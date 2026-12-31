-- Migration: RPC functions for atomic counter increments
-- Date: 2026-07-03
-- These replace SQLite's synchronous UPDATE scans_count = scans_count + 1
-- with atomic PostgreSQL operations via RPC, avoiding race conditions.

CREATE OR REPLACE FUNCTION increment_usage_counter(
  p_user_id UUID,
  p_month TEXT,
  p_scan_delta INTEGER DEFAULT 0,
  p_api_delta INTEGER DEFAULT 0
) RETURNS void
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
BEGIN
  INSERT INTO usage_logs (id, user_id, month, scans_count, api_calls, storage_bytes, updated_at)
  VALUES (gen_random_uuid(), p_user_id, p_month, GREATEST(p_scan_delta, 0), GREATEST(p_api_delta, 0), 0, NOW())
  ON CONFLICT (user_id, month) DO UPDATE SET
    scans_count = usage_logs.scans_count + GREATEST(p_scan_delta, 0),
    api_calls = usage_logs.api_calls + GREATEST(p_api_delta, 0),
    updated_at = NOW();
END;
$$;

CREATE OR REPLACE FUNCTION increment_daily_scan(
  p_user_id UUID,
  p_scan_date DATE
) RETURNS void
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
BEGIN
  INSERT INTO daily_scan_logs (id, user_id, scan_date, scan_count, updated_at)
  VALUES (gen_random_uuid(), p_user_id, p_scan_date, 1, NOW())
  ON CONFLICT (user_id, scan_date) DO UPDATE SET
    scan_count = daily_scan_logs.scan_count + 1,
    updated_at = NOW();
END;
$$;
