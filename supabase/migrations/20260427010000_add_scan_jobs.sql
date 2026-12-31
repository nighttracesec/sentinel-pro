-------------------------------------------------------------------------------
-- Migration: Add scan_jobs table for async queue processing
-------------------------------------------------------------------------------

-- 1. Enum for job status
DO $$ BEGIN
  CREATE TYPE job_status_enum AS ENUM ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED');
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- 2. Core jobs table
CREATE TABLE IF NOT EXISTS scan_jobs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL, -- References auth.users
    repo_full_name VARCHAR(255) NOT NULL,
    pr_number INTEGER, -- Nullable if it's a full repo scan
    status job_status_enum NOT NULL DEFAULT 'PENDING',
    metadata JSONB DEFAULT '{}'::jsonb,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Indexes for Worker Polling and UI Realtime
CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_user ON scan_jobs(user_id, created_at DESC);

-- 4. Enable RLS
ALTER TABLE scan_jobs ENABLE ROW LEVEL SECURITY;

-- Policy: Users can insert their own jobs
DO $$ BEGIN
  CREATE POLICY "Users can create their own jobs"
  ON scan_jobs
  FOR INSERT
  WITH CHECK (auth.uid() = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Policy: Users can view their own jobs
DO $$ BEGIN
  CREATE POLICY "Users can view their own jobs"
  ON scan_jobs
  FOR SELECT
  USING (auth.uid() = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- 5. Enable Realtime for the table
BEGIN;
  DROP PUBLICATION IF EXISTS supabase_realtime;
  CREATE PUBLICATION supabase_realtime;
COMMIT;
DO $$ BEGIN
  ALTER PUBLICATION supabase_realtime ADD TABLE scan_jobs;
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
DO $$ BEGIN
  ALTER PUBLICATION supabase_realtime ADD TABLE intelligence_events;
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
