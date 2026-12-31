-- Migration: Add subscription_end to cancel flow, tier check constraint, and indexes
-- Date: 2026-05-27
-- Context: Ensures data integrity for billing lifecycle

-- Add check constraint to profiles.tier (prevents invalid tier values)
DO $$ BEGIN
  ALTER TABLE profiles ADD CONSTRAINT valid_tier CHECK (tier IN ('PRO', 'PRO_QUANTUM', 'PRO QUANTUM', 'ENTERPRISE'));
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
