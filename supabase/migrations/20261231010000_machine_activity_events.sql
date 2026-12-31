-- Machine activity history: append-only per-event telemetry for Cloud, CLI, Oracle, Audit and Runtime.
-- Additive and idempotent. Never overwrites usage_logs counters; usage_logs.machine_name/client_ip/module
-- are maintained as last-known identity by application code.

BEGIN;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'usage_logs') THEN
    ALTER TABLE public.usage_logs ADD COLUMN IF NOT EXISTS machine_name text DEFAULT 'unknown-machine';
    ALTER TABLE public.usage_logs ADD COLUMN IF NOT EXISTS client_ip text;
    ALTER TABLE public.usage_logs ADD COLUMN IF NOT EXISTS module text DEFAULT 'cloud';
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.machine_activity_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  group_id uuid,
  machine_name text NOT NULL DEFAULT 'unknown-machine',
  client_ip text,
  module text NOT NULL DEFAULT 'cloud' CHECK (module IN ('cli', 'oracle', 'audit', 'runtime', 'cloud')),
  event_type text NOT NULL DEFAULT 'api',
  resource text,
  api_calls integer NOT NULL DEFAULT 1 CHECK (api_calls >= 0),
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_machine_activity_events_user_created
  ON public.machine_activity_events (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_machine_activity_events_group_created
  ON public.machine_activity_events (group_id, created_at DESC)
  WHERE group_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_machine_activity_events_machine
  ON public.machine_activity_events (machine_name);

CREATE INDEX IF NOT EXISTS idx_machine_activity_events_module
  ON public.machine_activity_events (module);

ALTER TABLE public.machine_activity_events ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Users can view their own machine activity" ON public.machine_activity_events;
CREATE POLICY "Users can view their own machine activity"
  ON public.machine_activity_events
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);

GRANT SELECT ON public.machine_activity_events TO authenticated;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'repository_scans') THEN
    ALTER TABLE public.repository_scans ADD COLUMN IF NOT EXISTS machine_name text;
    ALTER TABLE public.repository_scans ADD COLUMN IF NOT EXISTS client_ip text;
    ALTER TABLE public.repository_scans ADD COLUMN IF NOT EXISTS module text;
  END IF;
END $$;

COMMIT;
