-- Track A (Backend Architecture Audit, Layer 4): Webhook idempotency + cron run locks.
--
-- 1. webhook_events exists ONLY in SQLite today, so the PayPal webhook idempotency
--    upsert fails in production (relation does not exist) -> 500 -> PayPal re-delivers
--    -> the same event is applied again. This migration creates the table in Supabase
--    with a STATUS column so a delivery can be CLAIMED (PROCESSING), marked COMPLETED
--    only after successful processing, and re-processed when it FAILED (atomic, no TOCTOU).
-- 2. subscription-reconciliation and downgrades crons both fire at `0 */4 * * *`
--    without any mutual-exclusion, so overlapping runs double-apply DOWNGRADE. A
--    cron_locks table + acquire/release RPCs make runs mutually exclusive.

-- ---- 1. webhook_events (idempotency ledger) ----

CREATE TABLE IF NOT EXISTS webhook_events (
  id TEXT PRIMARY KEY,
  event_type TEXT,
  status TEXT NOT NULL DEFAULT 'PROCESSING' CHECK (status IN ('PROCESSING', 'COMPLETED', 'FAILED')),
  processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE webhook_events ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Service role can manage webhook events" ON webhook_events;
DO $$ BEGIN
  CREATE POLICY "Service role can manage webhook events"
    ON webhook_events
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Atomic claim of a webhook delivery.
-- Returns:
--   'CLAIMED'   -> this invocation owns the event and must process it
--   'COMPLETED' -> already fully processed (idempotency hit)
--   'IN_FLIGHT' -> being processed by another delivery right now
--   NULL        -> unknown row (should not happen)
CREATE OR REPLACE FUNCTION public.claim_webhook_event(p_event_id text, p_event_type text)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_claimed boolean;
  v_status text;
BEGIN
  -- First writer wins. (xmax = 0) is true only for a real insert; on conflict
  -- the RETURNING clause yields no row so v_claimed stays NULL.
  INSERT INTO webhook_events (id, event_type, status, processed_at)
  VALUES (p_event_id, p_event_type, 'PROCESSING', NOW())
  ON CONFLICT (id) DO NOTHING
  RETURNING (xmax = 0) INTO v_claimed;

  IF v_claimed IS TRUE THEN
    RETURN 'CLAIMED';
  END IF;

  SELECT status INTO v_status FROM webhook_events WHERE id = p_event_id;

  IF v_status = 'COMPLETED' THEN
    RETURN 'COMPLETED';
  END IF;

  IF v_status = 'FAILED' THEN
    -- A prior delivery failed (500). Take over the row atomically so the retry
    -- reprocesses instead of being swallowed.
    UPDATE webhook_events
    SET status = 'PROCESSING', event_type = p_event_type, processed_at = NOW()
    WHERE id = p_event_id AND status = 'FAILED'
    RETURNING status INTO v_status;
    IF v_status = 'PROCESSING' THEN
      RETURN 'CLAIMED';
    END IF;
  END IF;

  RETURN 'IN_FLIGHT';
END;
$$;

-- Mark a claimed event as finished. Only transitions a row that is currently
-- PROCESSING so a stale completion can never clobber a newer claim.
CREATE OR REPLACE FUNCTION public.finish_webhook_event(p_event_id text, p_success boolean)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  UPDATE webhook_events
  SET status = CASE WHEN p_success THEN 'COMPLETED' ELSE 'FAILED' END,
      processed_at = NOW()
  WHERE id = p_event_id AND status = 'PROCESSING';
END;
$$;

-- ---- 2. cron_locks (mutual exclusion for scheduled jobs) ----

CREATE TABLE IF NOT EXISTS cron_locks (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '15 minutes'),
  finished_at TIMESTAMPTZ
);

ALTER TABLE cron_locks ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Service role can manage cron locks" ON cron_locks;
DO $$ BEGIN
  CREATE POLICY "Service role can manage cron locks"
    ON cron_locks
    FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- Atomically acquire a lock for p_name. Returns the run_id when the caller owns
-- the lock, or NULL when another run holds it (or steals it only when expired).
CREATE OR REPLACE FUNCTION public.acquire_cron_lock(p_name text, p_ttl_seconds int DEFAULT 900)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_run_id text := gen_random_uuid()::text;
  v_now timestamptz := NOW();
  v_exp timestamptz := NOW() + make_interval(secs => p_ttl_seconds);
  v_claimed boolean;
  v_stolen text;
BEGIN
  INSERT INTO cron_locks (id, run_id, started_at, expires_at)
  VALUES (p_name, v_run_id, v_now, v_exp)
  ON CONFLICT (id) DO NOTHING
  RETURNING (xmax = 0) INTO v_claimed;

  IF v_claimed IS TRUE THEN
    RETURN v_run_id;
  END IF;

  -- Lock exists. Steal only when it is stale (expired).
  UPDATE cron_locks
  SET run_id = v_run_id, started_at = v_now, expires_at = v_exp
  WHERE id = p_name AND expires_at < v_now
  RETURNING run_id INTO v_stolen;

  IF v_stolen IS NOT NULL THEN
    RETURN v_run_id;
  END IF;

  RETURN NULL;
END;
$$;

-- Release the lock only if we still own it (matching run_id), so a stale
-- release can never remove a newer run's lock.
CREATE OR REPLACE FUNCTION public.release_cron_lock(p_name text, p_run_id text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  DELETE FROM cron_locks WHERE id = p_name AND run_id = p_run_id;
END;
$$;
