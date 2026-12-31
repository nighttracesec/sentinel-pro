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
