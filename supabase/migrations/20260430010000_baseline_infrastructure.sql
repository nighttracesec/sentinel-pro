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
