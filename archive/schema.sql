-- ============================================================
-- Migration: 20260427000000_elite_schema.sql (20260427_000000)
-- ============================================================

-- SENTINEL ELITE SCHEMA v1.0
-- Automated Deployment Script

-- 1. Repository Orquestration Table
CREATE TABLE IF NOT EXISTS repositories (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  github_id BIGINT UNIQUE NOT NULL,
  github_full_name TEXT NOT NULL,
  owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- 2. Security: Row Level Security
ALTER TABLE repositories ENABLE ROW LEVEL SECURITY;

-- 3. Policies: Owner Isolation
DO $$ 
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE policyname = 'Users can manage their own repositories'
    ) THEN
        CREATE POLICY "Users can manage their own repositories" 
        ON repositories 
        FOR ALL 
        TO authenticated 
        USING (auth.uid() = owner_id);
    END IF;
END $$;

-- 4. Forensic Scan Logs
CREATE TABLE IF NOT EXISTS scan_logs (
  id BIGSERIAL PRIMARY KEY,
  repository_id UUID REFERENCES repositories(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  risk_level INT NOT NULL,
  description TEXT,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

ALTER TABLE scan_logs ENABLE ROW LEVEL SECURITY;

DO $$ 
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE policyname = 'Users can view logs of their own repositories'
    ) THEN
        CREATE POLICY "Users can view logs of their own repositories" 
        ON scan_logs 
        FOR SELECT 
        TO authenticated 
        USING (
          EXISTS (
            SELECT 1 FROM repositories 
            WHERE repositories.id = scan_logs.repository_id 
            AND repositories.owner_id = auth.uid()
          )
        );
    END IF;
END $$;

-- ============================================================
-- Migration: 20260427010000_add_scan_jobs.sql (20260427_010000)
-- ============================================================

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

-- ============================================================
-- Migration: 20260430000000_add_feedback_and_logs.sql (20260430_000000)
-- ============================================================

-- Migration: Add Feedback and Log Management
-- Date: 2026-04-30

-- 1. Modificar tabla scan_jobs
ALTER TABLE scan_jobs 
ADD COLUMN IF NOT EXISTS is_pinned BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS user_note TEXT;

-- 2. Crear tabla finding_feedback
CREATE TABLE IF NOT EXISTS finding_feedback (
    id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
    scan_job_id UUID REFERENCES scan_jobs(id) ON DELETE CASCADE,
    repo_hash TEXT NOT NULL,
    rule_type TEXT NOT NULL,
    file_path TEXT,
    verdict TEXT NOT NULL CHECK (verdict IN ('LIKE', 'DISLIKE')),
    reason TEXT,
    comment TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Habilitar RLS en finding_feedback
ALTER TABLE finding_feedback ENABLE ROW LEVEL SECURITY;

-- Políticas temporales (asumimos que el usuario autenticado puede ver y crear)
DO $$ BEGIN
  CREATE POLICY "Enable read access for all users" ON finding_feedback
    FOR SELECT USING (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  CREATE POLICY "Enable insert for authenticated users" ON finding_feedback
    FOR INSERT WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- ============================================================
-- Migration: 20260430010000_baseline_infrastructure.sql (20260430_010000)
-- ============================================================

-- Migration: Baseline Infrastructure and Forensic Stabilizers
-- Date: 2026-04-30

-- 1. Add Baseline Risk columns to repositories
ALTER TABLE repositories 
ADD COLUMN IF NOT EXISTS baseline_risk FLOAT DEFAULT 0.0,
ADD COLUMN IF NOT EXISTS baseline_breakdown JSONB DEFAULT '{}';

-- 2. Add Scan Type and Soft Delete to scan_jobs
ALTER TABLE scan_jobs 
ADD COLUMN IF NOT EXISTS scan_type TEXT DEFAULT 'PR',
ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP WITH TIME ZONE;

-- 3. Create Audit Logs table
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action TEXT NOT NULL,
    actor_id UUID REFERENCES auth.users(id),
    target_id TEXT,
    metadata JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Enable RLS on audit_logs
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;

DO $$ BEGIN
  CREATE POLICY "Users can see their own audit logs" ON audit_logs
    FOR SELECT TO authenticated USING (auth.uid() = actor_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- ============================================================
-- Migration: 20260501000000_add_subscription_tier.sql (20260501_000000)
-- ============================================================

-- Migration: Add Subscription Tier to Profiles
-- Date: 2026-05-01

-- Asegurar que la tabla profiles existe y tiene la columna tier
DO $$ 
BEGIN
    IF EXISTS (SELECT FROM information_schema.tables WHERE table_name = 'profiles') THEN
        ALTER TABLE profiles ADD COLUMN IF NOT EXISTS tier TEXT DEFAULT 'FREE';
    END IF;
END $$;

-- ============================================================
-- Migration: 20260503000000_audit_logs_chain.sql (20260503_000000)
-- ============================================================

-- ══════════════════════════════════════════════════════════════
-- Sentinel: Cryptographic Audit Trail Table
-- Immutable, chained audit logs for enterprise compliance (SOC2)
-- ══════════════════════════════════════════════════════════════

CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  
  -- Action metadata
  action TEXT NOT NULL,                    -- e.g., 'FORENSIC_SCAN', 'REPO_ADDED', 'LOGIN'
  resource_type TEXT NOT NULL CHECK (resource_type IN ('REPO', 'SCAN', 'AUTH', 'CONFIG', 'BILLING')),
  resource_id TEXT NOT NULL,               -- ID of the affected resource
  metadata JSONB DEFAULT '{}',             -- Additional context
  
  -- Client fingerprint
  ip_address TEXT DEFAULT 'unknown',
  user_agent TEXT DEFAULT 'unknown',
  
  -- Cryptographic integrity chain
  integrity_hash TEXT NOT NULL,            -- SHA-256 of this entry's content
  previous_hash TEXT NOT NULL DEFAULT 'GENESIS_BLOCK',  -- Hash of the previous entry
  
  created_at TIMESTAMPTZ DEFAULT NOW() NOT NULL
);

-- If the table was created by the old migration (baseline_infrastructure),
-- migrate columns from old schema
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS user_id UUID;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS action TEXT;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS resource_type TEXT;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS resource_id TEXT;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS ip_address TEXT DEFAULT 'unknown';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS user_agent TEXT DEFAULT 'unknown';
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS integrity_hash TEXT;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS previous_hash TEXT DEFAULT 'GENESIS_BLOCK';
ALTER TABLE audit_logs ALTER COLUMN user_id SET NOT NULL;
ALTER TABLE audit_logs ALTER COLUMN action SET NOT NULL;
ALTER TABLE audit_logs ALTER COLUMN resource_type SET NOT NULL;
ALTER TABLE audit_logs ALTER COLUMN resource_id SET NOT NULL;
ALTER TABLE audit_logs ALTER COLUMN integrity_hash SET NOT NULL;

-- Index for chain verification (ordered traversal)
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at ASC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs (resource_type, resource_id);

-- RLS: Users can only read their own audit logs
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;

DO $$ BEGIN
  CREATE POLICY "Users can view their own audit logs"
    ON audit_logs FOR SELECT
    USING (auth.uid() = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  CREATE POLICY "Users can insert their own audit logs"
    ON audit_logs FOR INSERT
    WITH CHECK (auth.uid() = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Audit logs are append-only: no UPDATE or DELETE policies
-- This ensures immutability at the database level

-- ============================================================
-- Migration: 20260503010000_fix_scan_jobs_repo_hash.sql (20260503_010000)
-- ============================================================

-- Fix: Add missing repo_hash to scan_jobs which caused silent insert failures
ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS repo_hash TEXT;

-- ============================================================
-- Migration: 20260504000000_create_profiles_table.sql (20260504_000000)
-- ============================================================

-- Migration: Create Profiles Table
-- Date: 2026-05-04
-- Creates the profiles table that the codebase already queries

CREATE TABLE IF NOT EXISTS profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    email TEXT,
    username TEXT,
    tier TEXT DEFAULT 'FREE' NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_policies WHERE policyname = 'Users can manage their own profile'
    ) THEN
        CREATE POLICY "Users can manage their own profile"
        ON profiles
        FOR ALL
        TO authenticated
        USING (auth.uid() = id)
        WITH CHECK (auth.uid() = id);
    END IF;
END $$;

-- ============================================================
-- Migration: 20260505000000_fix_profiles_rls.sql (20260505_000000)
-- ============================================================

-- Migration: Fix Profiles RLS — block client-side tier upgrades
-- Date: 2026-05-05
-- Context: Tier changes must go through /api/billing/upgrade (service_role).
--          Client-side RLS should not allow direct UPDATE of profiles.

-- Remove the old permissive policy that allowed ALL operations
DROP POLICY IF EXISTS "Users can manage their own profile" ON profiles;

-- Allow SELECT (users can read their own profile)
DO $$ BEGIN
  CREATE POLICY "Users can read own profile"
    ON profiles
    FOR SELECT
    TO authenticated
    USING (auth.uid() = id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Allow INSERT (onboarding creates the profile row)
DO $$ BEGIN
  CREATE POLICY "Users can insert own profile"
    ON profiles
    FOR INSERT
    TO authenticated
    WITH CHECK (auth.uid() = id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- NOTE: UPDATE and DELETE are intentionally omitted.
-- Tier upgrades are performed server-side via /api/billing/upgrade
-- which uses the service_role key (bypasses RLS).
-- Profile metadata (username, email) can be updated in a future migration
-- if a dedicated profile settings page is added.

-- ============================================================
-- Migration: 20260506000000_add_subscription_cycle.sql (20260506_000000)
-- ============================================================

-- Migration: Add Subscription Cycle Columns
-- Date: 2026-05-06
-- Tracks payment cycles, enables scheduled downgrades at next cycle end

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS subscription_start TIMESTAMP WITH TIME ZONE;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS subscription_end TIMESTAMP WITH TIME ZONE;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS scheduled_tier TEXT;

-- ============================================================
-- Migration: 20260519000000_add_scan_jobs.sql (20260519_000000)
-- ============================================================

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

-- ============================================================
-- Migration: 20260519000001_add_paypal_subscription_id.sql (20260519_000001)
-- ============================================================

-- Migration: Add paypal_subscription_id to profiles
-- Date: 2026-05-19
-- Tracks PayPal subscription IDs for recurring billing

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS paypal_subscription_id TEXT;

-- ============================================================
-- Migration: 20260527000000_fix_finding_feedback_rls.sql (20260527_000000)
-- ============================================================

-- Migration: Fix finding_feedback RLS — scope reads to own scans
-- Date: 2026-05-27
-- Context: Previous policy allowed any authenticated user to SELECT all feedback.
--          New policy restricts SELECT to feedback on scan_jobs owned by the user.

-- Remove overly permissive policies
DROP POLICY IF EXISTS "Enable read access for all users" ON finding_feedback;
DROP POLICY IF EXISTS "Enable insert for authenticated users" ON finding_feedback;

-- Allow SELECT only if the feedback's scan_job_id is owned by the current user
DO $$ BEGIN
  CREATE POLICY "Users can read own feedback"
    ON finding_feedback
    FOR SELECT
    TO authenticated
    USING (
      EXISTS (
        SELECT 1 FROM scan_jobs
        WHERE scan_jobs.id = finding_feedback.scan_job_id
        AND scan_jobs.user_id = auth.uid()
      )
    );
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Allow INSERT — any authenticated user can insert, but the app-layer
-- now verifies scan_job ownership before inserting (see forensics/feedback/route.ts)
DO $$ BEGIN
  CREATE POLICY "Users can insert feedback on own scans"
    ON finding_feedback
    FOR INSERT
    TO authenticated
    WITH CHECK (
      EXISTS (
        SELECT 1 FROM scan_jobs
        WHERE scan_jobs.id = finding_feedback.scan_job_id
        AND scan_jobs.user_id = auth.uid()
      )
    );
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- No UPDATE or DELETE policies — feedback is immutable once created

-- ============================================================
-- Migration: 20260527010000_billing_lifecycle_integrity.sql (20260527_010000)
-- ============================================================

-- Migration: Add subscription_end to cancel flow, tier check constraint, and indexes
-- Date: 2026-05-27
-- Context: Ensures data integrity for billing lifecycle

-- Add check constraint to profiles.tier (prevents invalid tier values)
DO $$ BEGIN
  ALTER TABLE profiles ADD CONSTRAINT valid_tier CHECK (tier IN ('ENTERPRISE'));
EXCEPTION
  WHEN duplicate_object THEN NULL;
  WHEN check_violation THEN NULL;
END $$;

-- Add index on paypal_subscription_id for webhook lookups
CREATE INDEX IF NOT EXISTS idx_profiles_paypal_sub_id ON profiles (paypal_subscription_id);

-- Add index on scheduled_tier + subscription_end for cron job
CREATE INDEX IF NOT EXISTS idx_profiles_scheduled ON profiles (scheduled_tier, subscription_end);

-- Ensure scan_jobs has an index on deleted_at for purge queries
CREATE INDEX IF NOT EXISTS idx_scan_jobs_deleted_at ON scan_jobs (deleted_at);

-- Ensure finding_feedback has proper cascade from scan_jobs (if not already)
DO $$ BEGIN
  ALTER TABLE finding_feedback DROP CONSTRAINT IF EXISTS finding_feedback_scan_job_id_fkey;
EXCEPTION
  WHEN undefined_object THEN NULL;
END $$;
DO $$ BEGIN
  ALTER TABLE finding_feedback ADD CONSTRAINT finding_feedback_scan_job_id_fkey
    FOREIGN KEY (scan_job_id) REFERENCES scan_jobs(id) ON DELETE CASCADE;
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
