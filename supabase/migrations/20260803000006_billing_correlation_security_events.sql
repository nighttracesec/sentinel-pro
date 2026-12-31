-- Migration B (ADR-0011): billing_events enrichment + security_events — NON-DESTRUCTIVE
-- 1. billing_events gains typed external-state + correlation columns so history
--    does not depend on re-querying PayPal later. Permanent attributes get typed
--    columns; metadata JSONB is reserved for genuinely unknown data (per ADR-0011
--    metadata discipline rule).
-- 2. security_events: write-only timeline of security-relevant actions, same
--    shape/discipline as billing_events.

ALTER TABLE billing_events ADD COLUMN IF NOT EXISTS paypal_status TEXT;
ALTER TABLE billing_events ADD COLUMN IF NOT EXISTS paypal_response_id TEXT;
ALTER TABLE billing_events ADD COLUMN IF NOT EXISTS webhook_id TEXT;
ALTER TABLE billing_events ADD COLUMN IF NOT EXISTS request_id TEXT;

CREATE TABLE IF NOT EXISTS security_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  event TEXT NOT NULL CHECK (event IN (
    'LOGIN', 'PASSWORD_CHANGE', 'API_KEY_CREATED', 'API_KEY_REVOKED',
    'GITHUB_INSTALL', 'TOKEN_ROTATION', 'ADMIN_OVERRIDE', 'RLS_DENY', 'SCAN_BLOCKED'
  )),
  origin TEXT NOT NULL CHECK (origin IN ('webhook', 'cron', 'admin', 'manual', 'system', 'auth', 'api')),
  actor_user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  actor_ip TEXT,
  request_id TEXT,
  metadata JSONB DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_user_created ON security_events (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events (created_at);

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;

-- Users can read their own security timeline.
DROP POLICY IF EXISTS "Users can view own security events" ON security_events;
DO $$ BEGIN
  CREATE POLICY "Users can view own security events"
    ON security_events
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Service role manages everything; the client NEVER writes security history.
DROP POLICY IF EXISTS "Service role can manage security events" ON security_events;
DO $$ BEGIN
  CREATE POLICY "Service role can manage security events"
    ON security_events
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
