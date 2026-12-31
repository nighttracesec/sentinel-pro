-- Track A follow-up (Layer 4): harden RPC access + recover stuck webhook events.
--
-- 1. The 4 SECURITY DEFINER RPCs created in 20260804000000 were left executable
--    by PUBLIC/anon/authenticated (Postgres grants EXECUTE to PUBLIC by default).
--    Anyone holding the public anon key could acquire cron locks with a huge TTL
--    (DoS of billing crons) or write arbitrary rows into the webhook ledger.
--    Restrict to service_role (the backend) and grant EXECUTE explicitly so the
--    role keeps the privilege after it is revoked from PUBLIC.
-- 2. A webhook event that crashes between claim and finish stays PROCESSING
--    forever; every re-delivery gets IN_FLIGHT and the route answers 200, so the
--    event is absorbed permanently. Add a stale-lease recovery: claim_webhook_event
--    reclaims a PROCESSING row whose lease expired, and recover_stuck_webhook_events()
--    sweeps globally (invoked by the hourly downgrades cron).

-- ---- 1. Restrict RPC access to service_role ----

REVOKE ALL ON FUNCTION public.claim_webhook_event(text, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.finish_webhook_event(text, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.acquire_cron_lock(text, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.release_cron_lock(text, text) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.claim_webhook_event(text, text) TO service_role;
GRANT EXECUTE ON FUNCTION public.finish_webhook_event(text, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION public.acquire_cron_lock(text, integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.release_cron_lock(text, text) TO service_role;

-- ---- 2. Stale-lease recovery for PROCESSING webhook events ----

-- claim_webhook_event now reclaims a PROCESSING row whose lease expired (the
-- previous delivery crashed before finishing), so a retry reprocesses the event
-- instead of being swallowed by IN_FLIGHT. processed_at doubles as the lease
-- timestamp: set at claim time, refreshed at finish time.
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

  -- Previous delivery crashed mid-processing (lease expired): free the row so
  -- the retry below can take it over. Single-row UPDATE, so only one concurrent
  -- reclaim wins; the loser re-reads and gets IN_FLIGHT.
  UPDATE webhook_events
  SET status = 'FAILED'
  WHERE id = p_event_id
    AND status = 'PROCESSING'
    AND processed_at < NOW() - INTERVAL '5 minutes';

  SELECT status INTO v_status FROM webhook_events WHERE id = p_event_id;

  IF v_status = 'COMPLETED' THEN
    RETURN 'COMPLETED';
  END IF;

  IF v_status = 'FAILED' THEN
    -- A prior delivery failed (500 or stale lease). Take over the row atomically
    -- so the retry reprocesses instead of being swallowed.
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

-- Global sweep: mark any PROCESSING event whose lease expired as FAILED so a
-- future delivery reprocesses it. Called by the hourly downgrades cron.
CREATE OR REPLACE FUNCTION public.recover_stuck_webhook_events(p_stale_seconds integer DEFAULT 300)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_count integer;
BEGIN
  UPDATE webhook_events
  SET status = 'FAILED'
  WHERE status = 'PROCESSING'
    AND processed_at < NOW() - make_interval(secs => p_stale_seconds);
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;

REVOKE ALL ON FUNCTION public.recover_stuck_webhook_events(integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.recover_stuck_webhook_events(integer) TO service_role;

-- Index for the lease sweep (and future ledger cleanup).
CREATE INDEX IF NOT EXISTS idx_webhook_events_status_processed
  ON webhook_events (status, processed_at);
