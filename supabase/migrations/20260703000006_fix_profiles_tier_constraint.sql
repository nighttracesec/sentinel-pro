-- Migration: Fix profiles.tier CHECK constraint
-- Date: 2026-07-03
-- The valid_tier constraint from billing_lifecycle_integrity didn't include
-- 'FREE' or 'TEAM'. The trigger in 20260703000000 inserts with tier='FREE',
-- which would fail. Replace the constraint to cover all valid plan tiers.

ALTER TABLE profiles DROP CONSTRAINT IF EXISTS valid_tier;

ALTER TABLE profiles ADD CONSTRAINT valid_tier
  CHECK (tier IN ('FREE', 'PRO', 'TEAM', 'PRO_QUANTUM', 'PRO QUANTUM', 'ENTERPRISE'));
