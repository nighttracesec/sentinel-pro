-- Migration: Add Subscription Tier to Profiles
-- Date: 2026-05-01

-- Asegurar que la tabla profiles existe y tiene la columna tier
DO $$ 
BEGIN
    IF EXISTS (SELECT FROM information_schema.tables WHERE table_name = 'profiles') THEN
        ALTER TABLE profiles ADD COLUMN IF NOT EXISTS tier TEXT DEFAULT 'FREE';
    END IF;
END $$;
