-- Migration: Single $20/month plan (10,000 pulses) + machine tracking for event history
-- Safe & idempotent: uses IF NOT EXISTS throughout.

BEGIN;

-- 1. Single canonical plan catalog table for Sentinel Cloud SaaS
CREATE TABLE IF NOT EXISTS public.sentinel_plans (
  id text PRIMARY KEY,
  name text NOT NULL,
  price_usd numeric(10,2) NOT NULL,
  billing_interval text NOT NULL DEFAULT 'month',
  pulses_per_month integer NOT NULL,
  unlimited_accounts boolean NOT NULL DEFAULT true,
  active boolean NOT NULL DEFAULT true,
  description text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Upsert the single active $20/mo plan (10,000 pulses, free multi-account usage)
INSERT INTO public.sentinel_plans (
  id, name, price_usd, billing_interval, pulses_per_month, unlimited_accounts, active, description
) VALUES (
  'PRO',
  'Sentinel Cloud',
  20.00,
  'month',
  10000,
  true,
  true,
  'Single plan: $20/month for 10,000 API pulses shared across unlimited accounts and machines. Includes full Sentinel Cloud engine, Oracle, Audit, and Runtime evidence analysis.'
)
ON CONFLICT (id) DO UPDATE SET
  name = EXCLUDED.name,
  price_usd = EXCLUDED.price_usd,
  billing_interval = EXCLUDED.billing_interval,
  pulses_per_month = EXCLUDED.pulses_per_month,
  unlimited_accounts = EXCLUDED.unlimited_accounts,
  active = true,
  description = EXCLUDED.description,
  updated_at = now();

-- Deactivate any legacy plans if present
UPDATE public.sentinel_plans
SET active = false, updated_at = now()
WHERE id <> 'PRO';

-- 2. Machine tracking & module columns on usage_logs (if table exists)
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'usage_logs'
  ) THEN
    ALTER TABLE public.usage_logs
      ADD COLUMN IF NOT EXISTS machine_name text NOT NULL DEFAULT 'unknown-machine',
      ADD COLUMN IF NOT EXISTS client_ip text,
      ADD COLUMN IF NOT EXISTS module text NOT NULL DEFAULT 'cloud';

    CREATE INDEX IF NOT EXISTS idx_usage_logs_machine_name ON public.usage_logs (machine_name);
    CREATE INDEX IF NOT EXISTS idx_usage_logs_client_ip ON public.usage_logs (client_ip);
    CREATE INDEX IF NOT EXISTS idx_usage_logs_module ON public.usage_logs (module);
  END IF;
END $$;

-- 3. Machine tracking & module columns on repository_scans (if table exists)
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.tables
    WHERE table_schema = 'public' AND table_name = 'repository_scans'
  ) THEN
    ALTER TABLE public.repository_scans
      ADD COLUMN IF NOT EXISTS machine_name text NOT NULL DEFAULT 'unknown-machine',
      ADD COLUMN IF NOT EXISTS client_ip text,
      ADD COLUMN IF NOT EXISTS module text NOT NULL DEFAULT 'cloud';

    CREATE INDEX IF NOT EXISTS idx_repository_scans_machine_name ON public.repository_scans (machine_name);
    CREATE INDEX IF NOT EXISTS idx_repository_scans_client_ip ON public.repository_scans (client_ip);
    CREATE INDEX IF NOT EXISTS idx_repository_scans_module ON public.repository_scans (module);
  END IF;
END $$;

-- 4. RLS for sentinel_plans (public read-only catalog)
ALTER TABLE public.sentinel_plans ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'sentinel_plans'
      AND policyname = 'sentinel_plans_public_read'
  ) THEN
    CREATE POLICY sentinel_plans_public_read
      ON public.sentinel_plans
      FOR SELECT
      TO anon, authenticated
      USING (active = true);
  END IF;
END $$;

COMMIT;
