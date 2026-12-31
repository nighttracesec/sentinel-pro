-- Migration: Add billing fields to app_installations
-- Date: 2026-07-03
--
-- installed_by: GitHub user ID who installed the app (sender.id)
-- billing_user_id: Linked Sentinel profile (nullable until user links account)
-- tier: Plan tier for this installation ('TRIAL', 'FREE', 'PRO', etc.)

ALTER TABLE app_installations
  ADD COLUMN IF NOT EXISTS installed_by BIGINT,
  ADD COLUMN IF NOT EXISTS billing_user_id UUID REFERENCES profiles(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS tier TEXT NOT NULL DEFAULT 'TRIAL';

CREATE INDEX IF NOT EXISTS idx_app_installations_installed_by ON app_installations(installed_by);
