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
