-- Migration: Add Subscription Cycle Columns
-- Date: 2026-05-06
-- Tracks payment cycles, enables scheduled downgrades at next cycle end

ALTER TABLE profiles ADD COLUMN IF NOT EXISTS subscription_start TIMESTAMP WITH TIME ZONE;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS subscription_end TIMESTAMP WITH TIME ZONE;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS scheduled_tier TEXT;
