-- Migration: GitHub App integration tables + scan_jobs schema updates
-- Date: 2026-07-03

-- 1. App installations tracking table
CREATE TABLE IF NOT EXISTS app_installations (
    id BIGINT PRIMARY KEY,
    account_id BIGINT NOT NULL,
    account_login VARCHAR(255) NOT NULL,
    account_type VARCHAR(50) NOT NULL DEFAULT 'User',
    repo_selection VARCHAR(50) NOT NULL DEFAULT 'selected',
    permissions JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

ALTER TABLE app_installations ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  CREATE POLICY "Service role can manage app installations"
    ON app_installations FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE INDEX IF NOT EXISTS idx_app_installations_account ON app_installations(account_id);

-- 2. Add GitHub App columns to scan_jobs
ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS dedup_key TEXT;
ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS pr_commit_sha TEXT;
ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS installation_id BIGINT;
ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS scan_priority TEXT NOT NULL DEFAULT 'P2';

-- Unique index for dedup_key (only when non-null to avoid conflicts with existing NULL rows)
CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_jobs_dedup_key ON scan_jobs(dedup_key) WHERE dedup_key IS NOT NULL;

-- Index for priority-based worker ordering
CREATE INDEX IF NOT EXISTS idx_scan_jobs_priority ON scan_jobs(scan_priority, created_at);

-- Index for installation-based lookups
CREATE INDEX IF NOT EXISTS idx_scan_jobs_installation ON scan_jobs(installation_id);
