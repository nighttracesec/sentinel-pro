-- Migration: Add owner_id foreign key to finding_feedback
-- Date: 2026-05-29
-- Context: finding_feedback lacked a direct owner reference.
--          Ownership was only implied through scan_job_id -> scan_jobs -> user_id.
--          Adding owner_id provides a direct FK to profiles for simpler
--          queries and stronger referential integrity.

ALTER TABLE finding_feedback ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES profiles(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_finding_feedback_owner ON finding_feedback (owner_id);
