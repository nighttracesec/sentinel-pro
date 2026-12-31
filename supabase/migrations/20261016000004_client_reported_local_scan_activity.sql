-- Authenticated local integrations may reserve a shared scan unit before
-- running locally, then report only sanitized metadata. This never claims the
-- server executed or independently verified the local scan.
BEGIN;

CREATE OR REPLACE FUNCTION public.settle_client_reported_scan_run(
  p_reservation_id UUID,
  p_actor_user_id UUID,
  p_group_id UUID,
  p_repository_id UUID,
  p_status TEXT,
  p_metadata JSONB
) RETURNS JSONB
SECURITY DEFINER SET search_path = '' LANGUAGE plpgsql AS $$
DECLARE
  v_row public.scan_quota_reservations%ROWTYPE;
  v_ctx JSONB;
  v_now TIMESTAMPTZ := pg_catalog.clock_timestamp();
  v_target_state TEXT;
BEGIN
  IF p_reservation_id IS NULL OR p_actor_user_id IS NULL OR p_group_id IS NULL
     OR p_repository_id IS NULL OR p_status IS NULL OR p_status NOT IN ('COMPLETED','FAILED','CANCELLED','CACHED')
     OR p_metadata IS NULL OR pg_catalog.pg_column_size(p_metadata) > 8192 THEN
    RETURN pg_catalog.jsonb_build_object('ok',false,'reason','INVALID_REQUEST');
  END IF;

  -- Re-check active membership, selected repository, START_SCANS, plan and payer
  -- at settlement time. Client metadata never supplies billing identity.
  SELECT result INTO v_ctx FROM public.resolve_group_scan_context(p_actor_user_id,p_group_id,p_repository_id) AS authz(result);
  IF coalesce((v_ctx->>'ok')::boolean,false) IS NOT TRUE THEN
    RETURN pg_catalog.jsonb_build_object('ok',false,'reason','GROUP_SCAN_FORBIDDEN');
  END IF;

  SELECT * INTO v_row FROM public.scan_quota_reservations WHERE reservation_id=p_reservation_id;
  IF NOT FOUND THEN RETURN pg_catalog.jsonb_build_object('ok',false,'reason','RESERVATION_CONTEXT_MISMATCH'); END IF;
  -- Keep the same lock order as reserve/commit/release RPCs: payer usage row,
  -- then reservation row. This avoids inversions under concurrent retries.
  PERFORM 1 FROM public.usage_logs WHERE user_id=v_row.billing_owner_id AND month=v_row.month FOR UPDATE;
  SELECT * INTO v_row FROM public.scan_quota_reservations
    WHERE reservation_id=p_reservation_id FOR UPDATE;
  IF NOT FOUND OR v_row.actor_user_id<>p_actor_user_id OR v_row.group_id<>p_group_id
     OR v_row.repository_id<>p_repository_id
     OR v_row.billing_owner_id IS DISTINCT FROM (v_ctx->>'billing_owner_id')::uuid THEN
    RETURN pg_catalog.jsonb_build_object('ok',false,'reason','RESERVATION_CONTEXT_MISMATCH');
  END IF;

  IF v_row.state IN ('COMMITTED','RELEASED','EXPIRED') THEN
    RETURN pg_catalog.jsonb_build_object('ok',true,'state',v_row.state,'idempotent',true);
  END IF;
  IF v_row.state<>'RESERVED' OR v_row.expires_at<=v_now THEN
    RETURN pg_catalog.jsonb_build_object('ok',false,'reason','RESERVATION_NOT_ACTIVE');
  END IF;

  IF p_status='COMPLETED' THEN
    v_target_state := 'COMMITTED';
    UPDATE public.scan_quota_reservations SET state=v_target_state,committed_at=v_now
      WHERE reservation_id=p_reservation_id AND state='RESERVED';
  ELSE
    v_target_state := 'RELEASED';
    PERFORM 1 FROM public.usage_logs WHERE user_id=v_row.billing_owner_id AND month=v_row.month FOR UPDATE;
    UPDATE public.usage_logs SET scans_count=scans_count-1,updated_at=v_now
      WHERE user_id=v_row.billing_owner_id AND month=v_row.month AND scans_count>0;
    IF NOT FOUND THEN RAISE EXCEPTION 'scan quota ledger inconsistent for reservation %',p_reservation_id; END IF;
    UPDATE public.scan_quota_reservations SET state=v_target_state,released_at=v_now
      WHERE reservation_id=p_reservation_id AND state='RESERVED';
  END IF;

  INSERT INTO public.collaboration_group_activity
    (group_id,actor_user_id,platform,event_type,resource_type,resource_id,status,provenance,scan_id,metadata)
  VALUES
    (p_group_id,p_actor_user_id,'ORACLE',
      CASE p_status WHEN 'COMPLETED' THEN 'LOCAL_SCAN_REPORTED' WHEN 'CACHED' THEN 'LOCAL_SCAN_CACHE_REPORTED' ELSE 'LOCAL_SCAN_FAILED_REPORTED' END,
      'REPOSITORY',p_repository_id::text,p_status,'CLIENT_REPORTED',NULL,
      p_metadata || pg_catalog.jsonb_build_object('quota',v_target_state,'reservation_id',p_reservation_id));

  RETURN pg_catalog.jsonb_build_object('ok',true,'state',v_target_state,'idempotent',false);
END;
$$;

REVOKE ALL ON FUNCTION public.settle_client_reported_scan_run(UUID,UUID,UUID,UUID,TEXT,JSONB) FROM PUBLIC,anon,authenticated,service_role;
GRANT EXECUTE ON FUNCTION public.settle_client_reported_scan_run(UUID,UUID,UUID,UUID,TEXT,JSONB) TO service_role;

COMMIT;
