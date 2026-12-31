-- Atomic, cross-instance rate limiting and quota admission.
--
-- Why this exists
-- ---------------
-- The API rate limits are `createSlidingWindowLimiter` instances held in module
-- memory. On Vercel every serverless instance has its own heap, so a limiter
-- built that way enforces `limit` per instance, not per subject: the effective
-- ceiling is `limit * <number of instances>`, and a caller who fans requests
-- across instances, or simply keeps landing on new ones, is not limited at all.
-- It is a performance guard wearing the costume of a security control.
--
-- The fix keeps the sliding-window semantics (no fixed-window boundary burst)
-- and moves the accounting into the database, where it is shared by every
-- instance and cannot be forked by the runtime.
--
-- The quota has the same shape of problem from the other side. Callers do
-- `checkApiQuota()` then `incrementApiCall()` as two separate round trips, so
-- N concurrent requests all read `used = limit - 1`, all pass, and all
-- increment: the quota is overshot by up to the concurrency of the burst. That
-- part is not addressed here, because `usage_logs.user_id` is UUID while
-- `subjectId` is a bearer subject that may not be one, and the callers disagree
-- on whether to meter on admission or after the work succeeds. Fixing it needs
-- that schema decision, not a guess.
--
-- Sliding window via a log
-- ------------------------
-- A sliding window over a shared store is normally a per-request row: count the
-- rows newer than the cutoff, insert one, done. The count-then-insert pair is
-- not atomic, so concurrent callers would each observe `limit - 1` and each
-- insert, overshooting exactly like the quota above. `pg_advisory_xact_lock`
-- keyed on the subject serialises the pair for that subject only, which makes
-- the window exact. Different subjects still proceed in parallel, and a hash
-- collision only costs a little serialisation -- never correctness.

CREATE TABLE IF NOT EXISTS public.rate_limit_events (
  id BIGSERIAL PRIMARY KEY,
  subject_key TEXT NOT NULL,
  hit_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The count is always "rows for this subject newer than X", newest first.
CREATE INDEX IF NOT EXISTS idx_rate_limit_events_subject
  ON public.rate_limit_events(subject_key, hit_at DESC);

-- Rows are only ever read for the current window, so unbounded growth would be
-- a slow-motion disk leak on a hot endpoint. Expiry is swept by the cron route;
-- this RPC also drops the caller's own expired rows so a single hot subject
-- cannot outrun the sweep.
CREATE OR REPLACE FUNCTION public.consume_rate_limit(
  p_key TEXT,
  p_limit INTEGER,
  p_window_ms INTEGER
)
RETURNS JSONB
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_now TIMESTAMPTZ := NOW();
  v_cutoff TIMESTAMPTZ;
  v_count INTEGER;
  v_oldest TIMESTAMPTZ;
  v_retry_ms INTEGER;
BEGIN
  IF p_key IS NULL OR p_key = '' THEN
    RETURN jsonb_build_object('allowed', false, 'retry_after_ms', COALESCE(p_window_ms, 0));
  END IF;

  -- A non-positive limit means "deny", not "allow everything": an unset or
  -- misconfigured limit must never become an unlimited window.
  IF p_limit IS NULL OR p_limit <= 0 THEN
    RETURN jsonb_build_object('allowed', false, 'retry_after_ms', COALESCE(p_window_ms, 0));
  END IF;

  IF p_window_ms IS NULL OR p_window_ms <= 0 THEN
    RETURN jsonb_build_object('allowed', false, 'retry_after_ms', 0);
  END IF;

  -- Serialise count-then-insert for this subject. Transaction-scoped, so the
  -- lock is released by COMMIT/ROLLBACK without an explicit unlock.
  PERFORM pg_advisory_xact_lock(hashtextextended('ratelimit:' || p_key, 0));

  v_cutoff := v_now - (p_window_ms || ' milliseconds')::interval;

  SELECT COUNT(*)::INTEGER INTO v_count
  FROM public.rate_limit_events
  WHERE subject_key = p_key AND hit_at > v_cutoff;

  -- Cheap, index-bounded cleanup of this subject's dead rows.
  DELETE FROM public.rate_limit_events
  WHERE subject_key = p_key AND hit_at <= v_cutoff;

  IF v_count < p_limit THEN
    INSERT INTO public.rate_limit_events (subject_key, hit_at) VALUES (p_key, v_now);
    RETURN jsonb_build_object(
      'allowed', true,
      'retry_after_ms', 0,
      'remaining', p_limit - v_count - 1
    );
  END IF;

  SELECT MIN(hit_at) INTO v_oldest
  FROM public.rate_limit_events
  WHERE subject_key = p_key AND hit_at > v_cutoff;

  -- When does the oldest surviving hit leave the window? That is the earliest
  -- moment a slot frees up. Clamped at 0 for the clock-skew case where the
  -- oldest row is somehow already older than the cutoff.
  v_retry_ms := GREATEST(0, CEIL(EXTRACT(EPOCH FROM ((v_oldest + (p_window_ms || ' milliseconds')::interval) - v_now)) * 1000))::INTEGER;

  RETURN jsonb_build_object(
    'allowed', false,
    'retry_after_ms', v_retry_ms,
    'remaining', 0
  );
END;
$$;

-- Bulk expiry for subjects that went quiet. Cheap: the index makes the age
-- filter a range scan, and this only ever runs from the cron route.
CREATE OR REPLACE FUNCTION public.purge_expired_rate_limit_events(p_older_than_ms INTEGER DEFAULT 3600000)
RETURNS INTEGER
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  DELETE FROM public.rate_limit_events
  WHERE hit_at <= NOW() - (COALESCE(p_older_than_ms, 3600000) || ' milliseconds')::interval;
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

-- ---------------------------------------------------------------------------
-- Privileges
-- ---------------------------------------------------------------------------
-- These are reachable over PostgREST at /rest/v1/rpc/<name>, and PostgREST
-- grants EXECUTE to PUBLIC by default. Left open, any anonymous caller could
-- call consume_rate_limit with a victim's subject key and saturate their window
-- -- a denial of service against that subject's own quota, delivered with one
-- request. Only the API (service role) needs these.

REVOKE ALL ON FUNCTION public.consume_rate_limit(TEXT, INTEGER, INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.consume_rate_limit(TEXT, INTEGER, INTEGER) FROM anon;
REVOKE ALL ON FUNCTION public.consume_rate_limit(TEXT, INTEGER, INTEGER) FROM authenticated;

REVOKE ALL ON FUNCTION public.purge_expired_rate_limit_events(INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.purge_expired_rate_limit_events(INTEGER) FROM anon;
REVOKE ALL ON FUNCTION public.purge_expired_rate_limit_events(INTEGER) FROM authenticated;

GRANT EXECUTE ON FUNCTION public.consume_rate_limit(TEXT, INTEGER, INTEGER) TO service_role;
GRANT EXECUTE ON FUNCTION public.purge_expired_rate_limit_events(INTEGER) TO service_role;

-- The table is service-role only, consistent with every other queue table here.
ALTER TABLE public.rate_limit_events ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  CREATE POLICY "Service role manages rate limit events"
    ON public.rate_limit_events FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;