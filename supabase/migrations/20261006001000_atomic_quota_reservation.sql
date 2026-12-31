-- ============================================================
-- SENTINEL CLOUD
-- Atomic API quota reservations (reservation_id based)
-- ============================================================

BEGIN;

DO $$
DECLARE
  v_duplicates INTEGER;
BEGIN
  SELECT COUNT(*)
    INTO v_duplicates
    FROM (
      SELECT user_id, month
      FROM public.usage_logs
      GROUP BY user_id, month
      HAVING COUNT(*) > 1
    ) d;
  IF v_duplicates > 0 THEN
    RAISE EXCEPTION 'usage_logs contains % duplicate (user_id, month) groups; reconcile before installing atomic quota', v_duplicates;
  END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS ux_usage_logs_user_month ON public.usage_logs(user_id, month);

CREATE TABLE IF NOT EXISTS public.api_call_reservations (
  reservation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL,
  month TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('RESERVED','COMMITTED','RELEASED','EXPIRED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '30 minutes'),
  committed_at TIMESTAMPTZ,
  released_at TIMESTAMPTZ,
  expired_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_api_call_reservations_user_month ON public.api_call_reservations(user_id, month);
CREATE INDEX IF NOT EXISTS idx_api_call_reservations_reserved_expiry ON public.api_call_reservations(state, expires_at) WHERE state = 'RESERVED';

ALTER TABLE public.api_call_reservations ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.api_call_reservations FROM PUBLIC, anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION public.reserve_api_call(p_user_id UUID, p_month TEXT, p_limit INTEGER)
RETURNS JSONB
SECURITY DEFINER
SET search_path = ''
LANGUAGE plpgsql
AS $$
DECLARE
  v_used INTEGER := 0;
  v_reservation_id UUID;
  v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
  v_has_users BOOLEAN := FALSE;
  v_user_exists BOOLEAN := FALSE;
BEGIN
  IF p_user_id IS NULL THEN
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'INVALID_USER');
  END IF;
  IF p_month IS NULL OR p_month !~ '^[0-9]{4}-(0[1-9]|1[0-2])$' THEN
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'INVALID_MONTH');
  END IF;
  IF p_limit IS NULL OR p_limit <= 0 THEN
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'NO_QUOTA', 'used', 0, 'limit', 0);
  END IF;

  SELECT EXISTS (
    SELECT 1
    FROM information_schema.tables
    WHERE table_schema = 'public'
      AND table_name   = 'users'
  )
  INTO v_has_users;

  IF v_has_users THEN
    SELECT EXISTS (SELECT 1 FROM public.users WHERE id = p_user_id)
      INTO v_user_exists;
    IF NOT v_user_exists THEN
      RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'USER_NOT_FOUND');
    END IF;
  END IF;

  INSERT INTO public.usage_logs (id, user_id, month, scans_count, api_calls, storage_bytes, updated_at)
  VALUES (gen_random_uuid(), p_user_id, p_month, 0, 0, 0, v_now)
  ON CONFLICT (user_id, month) DO NOTHING;

  SELECT COALESCE(api_calls, 0)
    INTO v_used
  FROM public.usage_logs
  WHERE user_id = p_user_id AND month = p_month
  FOR UPDATE;

  IF v_used >= p_limit THEN
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'QUOTA_EXHAUSTED', 'used', v_used, 'limit', p_limit);
  END IF;

  v_reservation_id := gen_random_uuid();

  UPDATE public.usage_logs
  SET api_calls = v_used + 1, updated_at = v_now
  WHERE user_id = p_user_id AND month = p_month;

  INSERT INTO public.api_call_reservations (reservation_id, user_id, month, state, created_at, expires_at)
  VALUES (v_reservation_id, p_user_id, p_month, 'RESERVED', v_now, v_now + INTERVAL '30 minutes');

  RETURN pg_catalog.jsonb_build_object(
    'allowed', true,
    'reservation_id', v_reservation_id,
    'used', v_used + 1,
    'limit', p_limit
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.commit_api_call(p_reservation_id UUID)
RETURNS JSONB
SECURITY DEFINER
SET search_path = ''
LANGUAGE plpgsql
AS $$
DECLARE
  v_user_id UUID;
  v_month TEXT;
  v_state TEXT;
  v_expires_at TIMESTAMPTZ;
  v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
  IF p_reservation_id IS NULL THEN
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'INVALID_RESERVATION');
  END IF;

  SELECT user_id, month, state, expires_at
    INTO v_user_id, v_month, v_state, v_expires_at
  FROM public.api_call_reservations
  WHERE reservation_id = p_reservation_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_NOT_FOUND');
  END IF;

  IF v_state = 'COMMITTED' THEN
    RETURN pg_catalog.jsonb_build_object('ok', true, 'state', 'COMMITTED', 'idempotent', true);
  END IF;
  IF v_state = 'RELEASED' THEN
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'ALREADY_RELEASED', 'state', 'RELEASED');
  END IF;
  IF v_state = 'EXPIRED' THEN
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_EXPIRED', 'state', 'EXPIRED');
  END IF;

  IF v_expires_at <= v_now THEN
    UPDATE public.usage_logs
    SET api_calls = api_calls - 1, updated_at = v_now
    WHERE user_id = v_user_id AND month = v_month AND api_calls > 0;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'quota ledger inconsistent: reservation % expired but usage counter could not be decremented', p_reservation_id;
    END IF;
    UPDATE public.api_call_reservations
    SET state = 'EXPIRED', expired_at = v_now
    WHERE reservation_id = p_reservation_id AND state = 'RESERVED';
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_EXPIRED', 'state', 'EXPIRED', 'idempotent', false);
  END IF;

  UPDATE public.api_call_reservations
  SET state = 'COMMITTED', committed_at = v_now
  WHERE reservation_id = p_reservation_id AND state = 'RESERVED';

  RETURN pg_catalog.jsonb_build_object('ok', true, 'state', 'COMMITTED', 'idempotent', false);
END;
$$;

CREATE OR REPLACE FUNCTION public.release_api_call(p_reservation_id UUID)
RETURNS JSONB
SECURITY DEFINER
SET search_path = ''
LANGUAGE plpgsql
AS $$
DECLARE
  v_user_id UUID;
  v_month TEXT;
  v_state TEXT;
  v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
  IF p_reservation_id IS NULL THEN
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'INVALID_RESERVATION');
  END IF;

  SELECT user_id, month, state
    INTO v_user_id, v_month, v_state
  FROM public.api_call_reservations
  WHERE reservation_id = p_reservation_id
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_NOT_FOUND');
  END IF;

  IF v_state = 'RELEASED' THEN
    RETURN pg_catalog.jsonb_build_object('ok', true, 'state', 'RELEASED', 'idempotent', true);
  END IF;
  IF v_state = 'COMMITTED' THEN
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'ALREADY_COMMITTED', 'state', 'COMMITTED');
  END IF;
  IF v_state = 'EXPIRED' THEN
    RETURN pg_catalog.jsonb_build_object('ok', true, 'state', 'EXPIRED', 'idempotent', true);
  END IF;

  UPDATE public.usage_logs
  SET api_calls = api_calls - 1, updated_at = v_now
  WHERE user_id = v_user_id AND month = v_month AND api_calls > 0;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'quota ledger inconsistent: reservation % could not release usage counter', p_reservation_id;
  END IF;

  UPDATE public.api_call_reservations
  SET state = 'RELEASED', released_at = v_now
  WHERE reservation_id = p_reservation_id AND state = 'RESERVED';

  RETURN pg_catalog.jsonb_build_object('ok', true, 'state', 'RELEASED', 'idempotent', false);
END;
$$;

CREATE OR REPLACE FUNCTION public.expire_api_call_reservations(p_batch_size INTEGER DEFAULT 500)
RETURNS INTEGER
SECURITY DEFINER
SET search_path = ''
LANGUAGE plpgsql
AS $$
DECLARE
  v_row RECORD;
  v_count INTEGER := 0;
  v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
  IF p_batch_size IS NULL OR p_batch_size <= 0 THEN
    RAISE EXCEPTION 'p_batch_size must be > 0';
  END IF;

  FOR v_row IN
    SELECT reservation_id, user_id, month
    FROM public.api_call_reservations
    WHERE state = 'RESERVED' AND expires_at <= v_now
    ORDER BY expires_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT p_batch_size
  LOOP
    UPDATE public.usage_logs
    SET api_calls = api_calls - 1, updated_at = v_now
    WHERE user_id = v_row.user_id AND month = v_row.month AND api_calls > 0;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'quota ledger inconsistent: reservation % has no releasable usage unit', v_row.reservation_id;
    END IF;
    UPDATE public.api_call_reservations
    SET state = 'EXPIRED', expired_at = v_now
    WHERE reservation_id = v_row.reservation_id AND state = 'RESERVED';
    v_count := v_count + 1;
  END LOOP;

  RETURN v_count;
END;
$$;

REVOKE ALL ON TABLE public.api_call_reservations FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.reserve_api_call(UUID,TEXT,INTEGER) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.commit_api_call(UUID) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.release_api_call(UUID) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.expire_api_call_reservations(INTEGER) FROM PUBLIC, anon, authenticated, service_role;

GRANT EXECUTE ON FUNCTION public.reserve_api_call(UUID,TEXT,INTEGER) TO service_role;
GRANT EXECUTE ON FUNCTION public.commit_api_call(UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.release_api_call(UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.expire_api_call_reservations(INTEGER) TO service_role;

COMMIT;
