-- Migration: Add scan_jobs table for Railway worker queue
-- Date: 2026-05-19
-- The Railway worker subscribes to this table via Supabase Realtime
-- and processes jobs asynchronously in isolated containers.

CREATE TABLE IF NOT EXISTS scan_jobs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    repo_full_name VARCHAR(255) NOT NULL,
    repo_hash VARCHAR(255),
    pr_number INTEGER,
    scan_type VARCHAR(50) DEFAULT 'PR',
    status VARCHAR(50) DEFAULT 'PENDING' NOT NULL,
    metadata JSONB DEFAULT '{}',
    error_message TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE scan_jobs ENABLE ROW LEVEL SECURITY;

CREATE INDEX IF NOT EXISTS idx_scan_jobs_status ON scan_jobs(status);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_user ON scan_jobs(user_id);
CREATE INDEX IF NOT EXISTS idx_scan_jobs_created ON scan_jobs(created_at);

DO $$ BEGIN
  CREATE POLICY "Users can view their own scan jobs"
    ON scan_jobs FOR SELECT
    TO authenticated
    USING (auth.uid() = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  CREATE POLICY "Service role can manage all scan jobs"
    ON scan_jobs FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
