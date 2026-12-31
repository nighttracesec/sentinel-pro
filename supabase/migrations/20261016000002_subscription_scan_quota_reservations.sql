-- Monthly hosted scan units. The reservation row is owned by the subscription
-- payer; actor_user_id is retained for future group-member attribution.
-- Local/offline scans do not call these RPCs.
BEGIN;

-- The billing service already writes/reads this PayPal status field; make the
-- production profile schema explicit so reservation checks can match it.
ALTER TABLE public.profiles ADD COLUMN IF NOT EXISTS paypal_status TEXT;

CREATE TABLE IF NOT EXISTS public.scan_quota_reservations (
  reservation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  billing_owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  actor_user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  group_id UUID,
  repository_id UUID REFERENCES public.repositories(id) ON DELETE SET NULL,
  month TEXT NOT NULL CHECK (month ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
  idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
  state TEXT NOT NULL CHECK (state IN ('RESERVED','COMMITTED','RELEASED','EXPIRED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '2 hours'),
  committed_at TIMESTAMPTZ,
  released_at TIMESTAMPTZ,
  expired_at TIMESTAMPTZ,
  UNIQUE (billing_owner_id, month, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_scan_quota_reservations_expiry
  ON public.scan_quota_reservations (expires_at)
  WHERE state = 'RESERVED';
CREATE INDEX IF NOT EXISTS idx_scan_quota_reservations_owner_month
  ON public.scan_quota_reservations (billing_owner_id, month, state);

ALTER TABLE public.scan_quota_reservations ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.scan_quota_reservations FROM PUBLIC, anon, authenticated, service_role;

-- Async hosted repository scans keep the reservation linked to their durable
-- queue row so only the worker's terminal transition settles the charge.
ALTER TABLE public.repository_scans
  ADD COLUMN IF NOT EXISTS scan_reservation_id UUID REFERENCES public.scan_quota_reservations(reservation_id);
ALTER TABLE public.repository_scans ADD COLUMN IF NOT EXISTS group_id UUID REFERENCES public.collaboration_groups(id) ON DELETE SET NULL;
ALTER TABLE public.repository_scans ADD COLUMN IF NOT EXISTS repository_id UUID REFERENCES public.repositories(id) ON DELETE SET NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_repository_scans_quota_reservation
  ON public.repository_scans(scan_reservation_id) WHERE scan_reservation_id IS NOT NULL;

CREATE OR REPLACE FUNCTION public.claim_repository_scan()
RETURNS JSONB SECURITY DEFINER SET search_path = public LANGUAGE plpgsql AS $$
DECLARE v_scan public.repository_scans%ROWTYPE; v_lease TEXT;
BEGIN
  SELECT rs.* INTO v_scan FROM public.repository_scans rs
  JOIN public.scan_quota_reservations qr ON qr.reservation_id = rs.scan_reservation_id
  WHERE rs.status = 'PENDING' AND qr.state = 'RESERVED' AND qr.expires_at > now()
  ORDER BY rs.created_at LIMIT 1 FOR UPDATE OF rs SKIP LOCKED;
  IF NOT FOUND THEN RETURN NULL; END IF;
  v_lease := gen_random_uuid()::text;
  UPDATE public.repository_scans SET status='PROCESSING', worker_lease=v_lease,
    claimed_until=now()+interval '2 minutes', started_at=coalesce(started_at,now()), updated_at=now()
    WHERE id=v_scan.id;
  RETURN jsonb_build_object('id',v_scan.id,'owner_id',v_scan.owner_id,'source',v_scan.source,
    'status','PROCESSING','repo_label',v_scan.repo_label,'commit_sha',v_scan.commit_sha,
    'archive_key',v_scan.archive_key,'archive_bytes',v_scan.archive_bytes,'worker_lease',v_lease,
    'created_at',v_scan.created_at,'updated_at',now());
END; $$;

CREATE OR REPLACE FUNCTION public.complete_repository_scan(
  p_scan_id UUID, p_lease TEXT, p_status TEXT, p_result JSONB, p_error TEXT
) RETURNS BOOLEAN SECURITY DEFINER SET search_path = public LANGUAGE plpgsql AS $$
DECLARE v_reservation UUID; v_owner UUID; v_actor UUID; v_group UUID; v_repo UUID; v_month TEXT; v_state TEXT; v_now TIMESTAMPTZ := clock_timestamp(); v_updated INTEGER;
BEGIN
  IF p_status NOT IN ('COMPLETED','FAILED') THEN RAISE EXCEPTION 'invalid terminal status: %',p_status; END IF;
  SELECT scan_reservation_id INTO v_reservation FROM public.repository_scans WHERE id=p_scan_id;
  SELECT billing_owner_id,actor_user_id,group_id,repository_id,month INTO v_owner,v_actor,v_group,v_repo,v_month FROM public.scan_quota_reservations WHERE reservation_id=v_reservation;
  IF v_reservation IS NULL OR v_owner IS NULL THEN RETURN FALSE; END IF;
  PERFORM 1 FROM public.usage_logs WHERE user_id=v_owner AND month=v_month FOR UPDATE;
  SELECT state INTO v_state FROM public.scan_quota_reservations WHERE reservation_id=v_reservation FOR UPDATE;
  IF v_state <> 'RESERVED' THEN RETURN FALSE; END IF;
  UPDATE public.repository_scans SET status=p_status::public.repository_scan_status, result=p_result,
    error_message=p_error, archive_key=NULL, archive_expires_at=NULL, completed_at=v_now,
    claimed_until=NULL, worker_lease=NULL, updated_at=v_now
    WHERE id=p_scan_id AND status='PROCESSING' AND worker_lease IS NOT DISTINCT FROM p_lease;
  GET DIAGNOSTICS v_updated = ROW_COUNT;
  IF v_updated = 0 THEN RETURN FALSE; END IF;
  IF p_status='COMPLETED' THEN
    UPDATE public.scan_quota_reservations SET state='COMMITTED',committed_at=v_now WHERE reservation_id=v_reservation;
  ELSE
    UPDATE public.usage_logs SET scans_count=scans_count-1,updated_at=v_now WHERE user_id=v_owner AND month=v_month AND scans_count>0;
    IF NOT FOUND THEN RAISE EXCEPTION 'scan quota ledger inconsistent'; END IF;
    UPDATE public.scan_quota_reservations SET state='RELEASED',released_at=v_now WHERE reservation_id=v_reservation;
  END IF;
  IF v_group IS NOT NULL THEN
    INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance,scan_id,metadata)
      VALUES(v_group,v_actor,'CLOUD',CASE WHEN p_status='COMPLETED' THEN 'SCAN_COMPLETED' ELSE 'SCAN_FAILED' END,'REPOSITORY',coalesce(v_repo::text,''),p_status,'SERVER_VERIFIED',p_scan_id,
        jsonb_build_object('quota',CASE WHEN p_status='COMPLETED' THEN 'COMMITTED' ELSE 'RELEASED' END,'hasResult',p_result IS NOT NULL));
  END IF;
  RETURN TRUE;
END; $$;

CREATE OR REPLACE FUNCTION public.heartbeat_repository_scan(p_scan_id UUID,p_lease TEXT)
RETURNS BOOLEAN SECURITY DEFINER SET search_path=public LANGUAGE plpgsql AS $$
DECLARE v_res UUID; v_owner UUID; v_month TEXT; v_state TEXT; v_updated INTEGER; v_now TIMESTAMPTZ:=clock_timestamp();
BEGIN
  SELECT scan_reservation_id INTO v_res FROM public.repository_scans WHERE id=p_scan_id;
  SELECT billing_owner_id,month INTO v_owner,v_month FROM public.scan_quota_reservations WHERE reservation_id=v_res;
  IF v_owner IS NULL THEN RETURN FALSE; END IF;
  PERFORM 1 FROM public.usage_logs WHERE user_id=v_owner AND month=v_month FOR UPDATE;
  SELECT state INTO v_state FROM public.scan_quota_reservations WHERE reservation_id=v_res FOR UPDATE;
  IF v_state <> 'RESERVED' THEN RETURN FALSE; END IF;
  UPDATE public.repository_scans SET claimed_until=v_now+interval '2 minutes',updated_at=v_now
    WHERE id=p_scan_id AND status='PROCESSING' AND worker_lease IS NOT DISTINCT FROM p_lease;
  GET DIAGNOSTICS v_updated=ROW_COUNT;
  IF v_updated > 0 THEN UPDATE public.scan_quota_reservations SET expires_at=v_now+interval '2 hours' WHERE reservation_id=v_res; END IF;
  RETURN v_updated > 0;
END; $$;

CREATE OR REPLACE FUNCTION public.cancel_repository_scan(p_scan_id UUID,p_owner_id TEXT)
RETURNS TEXT SECURITY DEFINER SET search_path=public LANGUAGE plpgsql AS $$
DECLARE v_key TEXT; v_res UUID; v_owner UUID; v_actor UUID; v_group UUID; v_repo UUID; v_month TEXT; v_state TEXT; v_now TIMESTAMPTZ:=clock_timestamp();
BEGIN
  SELECT scan_reservation_id INTO v_res FROM public.repository_scans WHERE id=p_scan_id AND owner_id=p_owner_id;
  SELECT billing_owner_id,actor_user_id,group_id,repository_id,month INTO v_owner,v_actor,v_group,v_repo,v_month FROM public.scan_quota_reservations WHERE reservation_id=v_res;
  IF v_owner IS NOT NULL THEN PERFORM 1 FROM public.usage_logs WHERE user_id=v_owner AND month=v_month FOR UPDATE; END IF;
  IF v_res IS NOT NULL THEN SELECT state INTO v_state FROM public.scan_quota_reservations WHERE reservation_id=v_res FOR UPDATE; END IF;
  SELECT archive_key INTO v_key FROM public.repository_scans WHERE id=p_scan_id AND owner_id=p_owner_id;
  UPDATE public.repository_scans SET status='CANCELLED',archive_key=NULL,archive_expires_at=NULL,
    completed_at=v_now,claimed_until=NULL,worker_lease=NULL,updated_at=v_now
    WHERE id=p_scan_id AND owner_id=p_owner_id AND status IN ('PENDING','PROCESSING');
  IF FOUND AND v_state='RESERVED' THEN
    UPDATE public.usage_logs SET scans_count=scans_count-1,updated_at=v_now WHERE user_id=v_owner AND month=v_month AND scans_count>0;
    IF NOT FOUND THEN RAISE EXCEPTION 'scan quota ledger inconsistent'; END IF;
    UPDATE public.scan_quota_reservations SET state='RELEASED',released_at=v_now WHERE reservation_id=v_res;
    IF v_group IS NOT NULL THEN INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance,scan_id,metadata)
      VALUES(v_group,v_actor,'CLOUD','SCAN_CANCELLED','REPOSITORY',coalesce(v_repo::text,''),'CANCELLED','SERVER_VERIFIED',p_scan_id,jsonb_build_object('quota','RELEASED')); END IF;
  END IF;
  RETURN v_key;
END; $$;

CREATE OR REPLACE FUNCTION public.reserve_scan_run(
  p_billing_owner_id UUID,
  p_actor_user_id UUID,
  p_plan TEXT,
  p_month TEXT,
  p_monthly_limit INTEGER,
  p_idempotency_key TEXT,
  p_group_id UUID DEFAULT NULL,
  p_repository_id UUID DEFAULT NULL
) RETURNS JSONB
SECURITY DEFINER SET search_path = '' LANGUAGE plpgsql AS $$
DECLARE
  v_used INTEGER := 0;
  v_existing public.scan_quota_reservations%ROWTYPE;
  v_profile RECORD;
  v_reservation_id UUID;
  v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
  IF p_billing_owner_id IS NULL OR p_actor_user_id IS NULL
     OR p_plan IS NULL OR upper(p_plan) NOT IN ('PRO','PRO_QUANTUM','ENTERPRISE')
     OR p_month IS NULL OR p_month !~ '^[0-9]{4}-(0[1-9]|1[0-2])$'
     OR p_monthly_limit IS NULL OR p_monthly_limit < 1
     OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 8 AND 128 THEN
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'INVALID_REQUEST');
  END IF;

  IF p_group_id IS NULL THEN
    IF p_billing_owner_id <> p_actor_user_id OR p_repository_id IS NOT NULL THEN
      RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'INVALID_BILLING_CONTEXT');
    END IF;
  ELSE
    IF p_repository_id IS NULL OR NOT EXISTS (
      SELECT 1 FROM public.resolve_group_scan_context(p_actor_user_id,p_group_id,p_repository_id) AS ctx(result)
      WHERE (ctx.result->>'ok')::boolean AND (ctx.result->>'billing_owner_id')::uuid=p_billing_owner_id
        AND upper(ctx.result->>'plan')=upper(p_plan)
    ) THEN
      RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'GROUP_SCAN_FORBIDDEN');
    END IF;
  END IF;

  SELECT tier, subscription_end, paypal_subscription_id, paypal_status
    INTO v_profile FROM public.profiles WHERE id = p_billing_owner_id;
  IF NOT FOUND THEN RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'SUBSCRIPTION_NOT_FOUND'); END IF;
  IF pg_catalog.upper(pg_catalog.regexp_replace(v_profile.tier, '\s+', '_', 'g')) <> upper(p_plan) THEN
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'PLAN_CHANGED');
  END IF;
  IF v_profile.subscription_end IS NOT NULL AND v_profile.subscription_end <= v_now
     AND (v_profile.paypal_subscription_id IS NULL OR
          upper(coalesce(v_profile.paypal_status, '')) NOT IN ('APPROVAL_PENDING','APPROVED','ACTIVE')) THEN
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'SUBSCRIPTION_EXPIRED');
  END IF;

  -- Serialize a payer's concurrent reservations through the canonical usage row.
  INSERT INTO public.usage_logs (id, user_id, month, scans_count, api_calls, storage_bytes, updated_at)
  VALUES (gen_random_uuid(), p_billing_owner_id, p_month, 0, 0, 0, v_now)
  ON CONFLICT (user_id, month) DO NOTHING;
  SELECT COALESCE(scans_count, 0) INTO v_used
    FROM public.usage_logs
    WHERE user_id = p_billing_owner_id AND month = p_month
    FOR UPDATE;

  SELECT * INTO v_existing
    FROM public.scan_quota_reservations
    WHERE billing_owner_id = p_billing_owner_id AND month = p_month AND idempotency_key = p_idempotency_key
    FOR UPDATE;
  IF FOUND THEN
    IF v_existing.actor_user_id <> p_actor_user_id THEN
      RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'IDEMPOTENCY_ACTOR_MISMATCH');
    END IF;
    IF v_existing.group_id IS DISTINCT FROM p_group_id OR v_existing.repository_id IS DISTINCT FROM p_repository_id THEN
      RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'IDEMPOTENCY_CONTEXT_MISMATCH');
    END IF;
    IF v_existing.state IN ('RESERVED','COMMITTED') THEN
      RETURN pg_catalog.jsonb_build_object(
        'allowed', true, 'reused', true, 'state', v_existing.state,
        'reservation_id', v_existing.reservation_id, 'used', v_used, 'limit', p_monthly_limit
      );
    END IF;
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'IDEMPOTENCY_KEY_SETTLED');
  END IF;

  IF v_used >= p_monthly_limit THEN
    RETURN pg_catalog.jsonb_build_object('allowed', false, 'reason', 'SCAN_QUOTA_EXHAUSTED', 'used', v_used, 'limit', p_monthly_limit);
  END IF;

  v_reservation_id := gen_random_uuid();
  UPDATE public.usage_logs SET scans_count = v_used + 1, updated_at = v_now
    WHERE user_id = p_billing_owner_id AND month = p_month;
  INSERT INTO public.scan_quota_reservations
    (reservation_id, billing_owner_id, actor_user_id, group_id, repository_id, month, idempotency_key, state, created_at, expires_at)
  VALUES
    (v_reservation_id, p_billing_owner_id, p_actor_user_id, p_group_id, p_repository_id, p_month, p_idempotency_key, 'RESERVED', v_now, v_now + INTERVAL '2 hours');
  RETURN pg_catalog.jsonb_build_object('allowed', true, 'reused', false, 'state', 'RESERVED',
    'reservation_id', v_reservation_id, 'used', v_used + 1, 'limit', p_monthly_limit);
END;
$$;

CREATE OR REPLACE FUNCTION public.commit_scan_run(p_reservation_id UUID)
RETURNS JSONB SECURITY DEFINER SET search_path = '' LANGUAGE plpgsql AS $$
DECLARE v_row public.scan_quota_reservations%ROWTYPE; v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
  SELECT * INTO v_row FROM public.scan_quota_reservations WHERE reservation_id = p_reservation_id;
  IF NOT FOUND THEN RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_NOT_FOUND'); END IF;
  PERFORM 1 FROM public.usage_logs WHERE user_id = v_row.billing_owner_id AND month = v_row.month FOR UPDATE;
  SELECT * INTO v_row FROM public.scan_quota_reservations WHERE reservation_id = p_reservation_id FOR UPDATE;
  IF NOT FOUND THEN RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_NOT_FOUND'); END IF;
  IF v_row.state = 'COMMITTED' THEN RETURN pg_catalog.jsonb_build_object('ok', true, 'state', 'COMMITTED', 'idempotent', true); END IF;
  IF v_row.state <> 'RESERVED' THEN RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_NOT_ACTIVE', 'state', v_row.state); END IF;
  IF v_row.expires_at <= v_now THEN
    UPDATE public.usage_logs SET scans_count = scans_count - 1, updated_at = v_now
      WHERE user_id = v_row.billing_owner_id AND month = v_row.month AND scans_count > 0;
    IF NOT FOUND THEN RAISE EXCEPTION 'scan quota ledger inconsistent for expired reservation %', p_reservation_id; END IF;
    UPDATE public.scan_quota_reservations SET state = 'EXPIRED', expired_at = v_now WHERE reservation_id = p_reservation_id;
    RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_EXPIRED');
  END IF;
  UPDATE public.scan_quota_reservations SET state = 'COMMITTED', committed_at = v_now WHERE reservation_id = p_reservation_id;
  RETURN pg_catalog.jsonb_build_object('ok', true, 'state', 'COMMITTED', 'idempotent', false);
END;
$$;

CREATE OR REPLACE FUNCTION public.release_scan_run(p_reservation_id UUID)
RETURNS JSONB SECURITY DEFINER SET search_path = '' LANGUAGE plpgsql AS $$
DECLARE v_row public.scan_quota_reservations%ROWTYPE; v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
  SELECT * INTO v_row FROM public.scan_quota_reservations WHERE reservation_id = p_reservation_id;
  IF NOT FOUND THEN RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_NOT_FOUND'); END IF;
  PERFORM 1 FROM public.usage_logs WHERE user_id = v_row.billing_owner_id AND month = v_row.month FOR UPDATE;
  SELECT * INTO v_row FROM public.scan_quota_reservations WHERE reservation_id = p_reservation_id FOR UPDATE;
  IF NOT FOUND THEN RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'RESERVATION_NOT_FOUND'); END IF;
  IF v_row.state = 'RELEASED' OR v_row.state = 'EXPIRED' THEN RETURN pg_catalog.jsonb_build_object('ok', true, 'state', v_row.state, 'idempotent', true); END IF;
  IF v_row.state = 'COMMITTED' THEN RETURN pg_catalog.jsonb_build_object('ok', false, 'reason', 'ALREADY_COMMITTED'); END IF;
  UPDATE public.usage_logs SET scans_count = scans_count - 1, updated_at = v_now
    WHERE user_id = v_row.billing_owner_id AND month = v_row.month AND scans_count > 0;
  IF NOT FOUND THEN RAISE EXCEPTION 'scan quota ledger inconsistent for reservation %', p_reservation_id; END IF;
  UPDATE public.scan_quota_reservations SET state = 'RELEASED', released_at = v_now WHERE reservation_id = p_reservation_id;
  RETURN pg_catalog.jsonb_build_object('ok', true, 'state', 'RELEASED', 'idempotent', false);
END;
$$;

CREATE OR REPLACE FUNCTION public.expire_scan_run_reservations(p_batch_size INTEGER DEFAULT 500)
RETURNS INTEGER SECURITY DEFINER SET search_path = '' LANGUAGE plpgsql AS $$
DECLARE v_row RECORD; v_count INTEGER := 0; v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
  IF p_batch_size IS NULL OR p_batch_size < 1 THEN RAISE EXCEPTION 'p_batch_size must be positive'; END IF;
  FOR v_row IN SELECT reservation_id, billing_owner_id, month FROM public.scan_quota_reservations
    WHERE state = 'RESERVED' AND expires_at <= v_now ORDER BY expires_at LIMIT p_batch_size
  LOOP
    PERFORM 1 FROM public.usage_logs WHERE user_id = v_row.billing_owner_id AND month = v_row.month FOR UPDATE;
    PERFORM 1 FROM public.scan_quota_reservations
      WHERE reservation_id = v_row.reservation_id AND state = 'RESERVED' AND expires_at <= v_now FOR UPDATE;
    IF NOT FOUND THEN CONTINUE; END IF;
    UPDATE public.usage_logs SET scans_count = scans_count - 1, updated_at = v_now
      WHERE user_id = v_row.billing_owner_id AND month = v_row.month AND scans_count > 0;
    IF NOT FOUND THEN RAISE EXCEPTION 'scan quota ledger inconsistent for reservation %', v_row.reservation_id; END IF;
    UPDATE public.scan_quota_reservations SET state = 'EXPIRED', expired_at = v_now WHERE reservation_id = v_row.reservation_id;
    UPDATE public.repository_scans SET status='CANCELLED',archive_key=NULL,archive_expires_at=NULL,
      completed_at=v_now,claimed_until=NULL,worker_lease=NULL,updated_at=v_now
      WHERE scan_reservation_id=v_row.reservation_id AND status IN ('PENDING','PROCESSING');
    INSERT INTO public.collaboration_group_activity(group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance,scan_id,metadata)
      SELECT qr.group_id,qr.actor_user_id,'SYSTEM','SCAN_RESERVATION_EXPIRED','REPOSITORY',coalesce(qr.repository_id::text,''),'EXPIRED','SERVER_VERIFIED',rs.id,jsonb_build_object('quota','RELEASED')
      FROM public.scan_quota_reservations qr JOIN public.repository_scans rs ON rs.scan_reservation_id=qr.reservation_id
      WHERE qr.reservation_id=v_row.reservation_id AND qr.group_id IS NOT NULL;
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END;
$$;

REVOKE ALL ON FUNCTION public.reserve_scan_run(UUID,UUID,TEXT,TEXT,INTEGER,TEXT,UUID,UUID) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.commit_scan_run(UUID) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.release_scan_run(UUID) FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.expire_scan_run_reservations(INTEGER) FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.reserve_scan_run(UUID,UUID,TEXT,TEXT,INTEGER,TEXT,UUID,UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.commit_scan_run(UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.release_scan_run(UUID) TO service_role;
GRANT EXECUTE ON FUNCTION public.expire_scan_run_reservations(INTEGER) TO service_role;
ALTER TABLE public.scan_quota_reservations
  ADD CONSTRAINT scan_quota_reservations_group_fk FOREIGN KEY (group_id) REFERENCES public.collaboration_groups(id) ON DELETE SET NULL;
COMMIT;

