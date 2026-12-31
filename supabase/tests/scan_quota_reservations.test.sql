-- Run with `supabase test db` against a disposable local Supabase database.
-- Fixtures and quota writes are rolled back; this does not contact production.
BEGIN;

INSERT INTO auth.users (id, email)
VALUES
  ('a1000000-0000-4000-8000-000000000001', 'quota-owner-a@example.invalid'),
  ('a1000000-0000-4000-8000-000000000002', 'quota-actor-b@example.invalid'),
  ('a1000000-0000-4000-8000-000000000003', 'quota-owner-c@example.invalid'),
  ('a1000000-0000-4000-8000-000000000004', 'quota-actor-d@example.invalid'),
  ('a1000000-0000-4000-8000-000000000005', 'quota-expired-owner@example.invalid')
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.profiles (id, email, tier, subscription_end, paypal_subscription_id, paypal_status)
VALUES
  ('a1000000-0000-4000-8000-000000000001', 'quota-owner-a@example.invalid', 'PRO', now() + interval '30 days', null, null),
  ('a1000000-0000-4000-8000-000000000003', 'quota-owner-c@example.invalid', 'PRO', now() + interval '30 days', null, null),
  ('a1000000-0000-4000-8000-000000000005', 'quota-expired-owner@example.invalid', 'PRO', now() - interval '1 day', null, null)
ON CONFLICT (id) DO UPDATE SET tier = EXCLUDED.tier, subscription_end = EXCLUDED.subscription_end,
  paypal_subscription_id = EXCLUDED.paypal_subscription_id, paypal_status = EXCLUDED.paypal_status;

SET LOCAL ROLE service_role;
DO $$
DECLARE
  v_first jsonb;
  v_retry jsonb;
  v_second jsonb;
  v_denied jsonb;
  v_actor_mismatch jsonb;
  v_expired jsonb;
  v_other_tenant jsonb;
  v_rollover jsonb;
  v_commit jsonb;
  v_commit_retry jsonb;
  v_release jsonb;
  v_release_retry jsonb;
BEGIN
  v_first := public.reserve_scan_run(
    'a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000001',
    'PRO', '2026-10', 2, 'quota-retry-key-0001');
  IF v_first->>'allowed' <> 'true' OR v_first->>'used' <> '1' THEN RAISE EXCEPTION 'first reservation not admitted: %', v_first; END IF;

  v_retry := public.reserve_scan_run(
    'a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000001',
    'PRO', '2026-10', 2, 'quota-retry-key-0001');
  IF v_retry->>'reused' <> 'true' OR v_retry->>'reservation_id' <> v_first->>'reservation_id' THEN RAISE EXCEPTION 'idempotent retry created a second reservation: %', v_retry; END IF;

  v_second := public.reserve_scan_run(
    'a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000002',
    'PRO', '2026-10', 2, 'quota-second-key-0002');
  IF v_second->>'allowed' <> 'true' OR v_second->>'used' <> '2' THEN RAISE EXCEPTION 'second actor did not share owner quota: %', v_second; END IF;

  v_actor_mismatch := public.reserve_scan_run(
    'a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000002',
    'PRO', '2026-10', 2, 'quota-retry-key-0001');
  IF v_actor_mismatch->>'reason' <> 'IDEMPOTENCY_ACTOR_MISMATCH' THEN RAISE EXCEPTION 'idempotency key accepted for another actor: %', v_actor_mismatch; END IF;

  v_denied := public.reserve_scan_run(
    'a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000001',
    'PRO', '2026-10', 2, 'quota-over-limit-key-0003');
  IF v_denied->>'reason' <> 'SCAN_QUOTA_EXHAUSTED' THEN RAISE EXCEPTION 'owner quota exceeded: %', v_denied; END IF;

  v_commit := public.commit_scan_run((v_first->>'reservation_id')::uuid);
  v_commit_retry := public.commit_scan_run((v_first->>'reservation_id')::uuid);
  IF v_commit->>'ok' <> 'true' OR v_commit_retry->>'idempotent' <> 'true' THEN RAISE EXCEPTION 'commit was not idempotent: %, %', v_commit, v_commit_retry; END IF;
  v_release := public.release_scan_run((v_second->>'reservation_id')::uuid);
  v_release_retry := public.release_scan_run((v_second->>'reservation_id')::uuid);
  IF v_release->>'ok' <> 'true' OR v_release_retry->>'idempotent' <> 'true' THEN RAISE EXCEPTION 'release was not idempotent: %, %', v_release, v_release_retry; END IF;

  v_expired := public.reserve_scan_run(
    'a1000000-0000-4000-8000-000000000005', 'a1000000-0000-4000-8000-000000000005',
    'PRO', '2026-10', 50, 'quota-expired-sub-key-0004');
  IF v_expired->>'reason' <> 'SUBSCRIPTION_EXPIRED' THEN RAISE EXCEPTION 'expired subscription was admitted: %', v_expired; END IF;

  v_other_tenant := public.reserve_scan_run(
    'a1000000-0000-4000-8000-000000000003', 'a1000000-0000-4000-8000-000000000004',
    'PRO', '2026-11', 2, 'quota-retry-key-0001');
  IF v_other_tenant->>'allowed' <> 'true' OR v_other_tenant->>'used' <> '1' THEN RAISE EXCEPTION 'separate tenant inherited another owner quota: %', v_other_tenant; END IF;

  v_rollover := public.reserve_scan_run(
    'a1000000-0000-4000-8000-000000000001', 'a1000000-0000-4000-8000-000000000001',
    'PRO', '2026-11', 2, 'quota-retry-key-0001');
  IF v_rollover->>'allowed' <> 'true' OR v_rollover->>'used' <> '1' THEN RAISE EXCEPTION 'new period reused previous balance: %', v_rollover; END IF;
END;
$$;

RESET ROLE;
UPDATE public.scan_quota_reservations
SET expires_at = now() - interval '1 minute'
WHERE billing_owner_id = 'a1000000-0000-4000-8000-000000000001'
  AND month = '2026-11' AND idempotency_key = 'quota-retry-key-0001';
SET LOCAL ROLE service_role;
DO $$
DECLARE v_expired_count integer;
BEGIN
  v_expired_count := public.expire_scan_run_reservations(10);
  IF v_expired_count <> 1 THEN RAISE EXCEPTION 'abandoned reservation was not recovered: %', v_expired_count; END IF;
  IF (SELECT scans_count FROM public.usage_logs WHERE user_id = 'a1000000-0000-4000-8000-000000000001' AND month = '2026-11') <> 0 THEN
    RAISE EXCEPTION 'abandoned reservation continued to occupy quota';
  END IF;
END;
$$;

ROLLBACK;
