-- Migration A (ADR-0011): Canonical billing schema — NON-DESTRUCTIVE
-- Adds billing observability/state columns to profiles and creates the
-- billing_events history table. No existing column is altered or dropped and
-- no read path changes. The username→UUID cutover happens in a later phase.

-- 1. profiles: cached PayPal state + observability timestamps
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS subscription_status TEXT;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS last_webhook_at TIMESTAMPTZ;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS last_reconciled_at TIMESTAMPTZ;
ALTER TABLE profiles ADD COLUMN IF NOT EXISTS next_check_at TIMESTAMPTZ;

-- 2. billing_events: write-only history of every billing transition.
--    Values are CHECK-constrained so garbage cannot enter even if a future
--    backend writes to the table directly. Tier set mirrors profiles.valid_tier.
CREATE TABLE IF NOT EXISTS billing_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  event TEXT NOT NULL CHECK (event IN (
    'SUB_CREATED', 'SUB_ACTIVATED', 'RENEWAL', 'UPGRADE', 'DOWNGRADE',
    'RECONCILIATION', 'WEBHOOK', 'SYNC_NOW', 'ADMIN_ADJUSTMENT'
  )),
  from_tier TEXT CHECK (from_tier IN ('FREE', 'PRO', 'TEAM', 'PRO_QUANTUM', 'PRO QUANTUM', 'ENTERPRISE')),
  to_tier TEXT CHECK (to_tier IN ('FREE', 'PRO', 'TEAM', 'PRO_QUANTUM', 'PRO QUANTUM', 'ENTERPRISE')),
  origin TEXT NOT NULL CHECK (origin IN ('webhook', 'cron', 'admin', 'manual', 'system')),
  actor_user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  actor_ip TEXT,
  paypal_subscription_id TEXT,
  metadata JSONB DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_billing_events_user_created ON billing_events (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_billing_events_created ON billing_events (created_at);

ALTER TABLE billing_events ENABLE ROW LEVEL SECURITY;

-- Users can read their own billing history (support/self-service view).
DROP POLICY IF EXISTS "Users can view own billing events" ON billing_events;
DO $$ BEGIN
  CREATE POLICY "Users can view own billing events"
    ON billing_events
    FOR SELECT
    TO authenticated
    USING ((SELECT auth.uid()) = user_id);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Service role manages everything; the client NEVER writes billing history.
DROP POLICY IF EXISTS "Service role can manage billing events" ON billing_events;
DO $$ BEGIN
  CREATE POLICY "Service role can manage billing events"
    ON billing_events
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;
