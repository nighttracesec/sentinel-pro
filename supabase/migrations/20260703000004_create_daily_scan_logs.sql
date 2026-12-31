-- Migration: Create daily_scan_logs table
-- Date: 2026-07-03
-- Tracks daily scan counts per user for usage metering.
-- Existed only in SQLite (src/lib/local-db.ts). Now added to Supabase.

CREATE TABLE IF NOT EXISTS daily_scan_logs (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  scan_date DATE NOT NULL,
  scan_count INTEGER DEFAULT 0,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  UNIQUE(user_id, scan_date)
);

ALTER TABLE daily_scan_logs ENABLE ROW LEVEL SECURITY;

CREATE POLICY "daily_scan_logs_owner_access" ON daily_scan_logs
  FOR ALL
  TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);

CREATE INDEX IF NOT EXISTS idx_daily_scan_logs_user_date ON daily_scan_logs(user_id, scan_date);
