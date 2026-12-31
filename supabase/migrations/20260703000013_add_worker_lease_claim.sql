-- Migration: Worker lease token in claim_pending_job
-- Date: 2026-08-10
--
-- G3-B (evidence binding — single active execution authority).
--
-- A job row can be CANCELLED and later REACTIVATED (re-push of the same SHA,
-- same row id). "status = 'PROCESSING'" then no longer identifies a specific
-- execution: a stale worker from the cancelled claim could win the completion
-- transition against the new worker's claim. To make "who owns this execution"
-- unambiguous, the claim mints a per-claim lease token (worker_lease) stored in
-- metadata. complete()/publication guards match it atomically.
--
-- Old claims (pre-migration) have no worker_lease: the queue falls back to the
-- status-only guard for them.

CREATE OR REPLACE FUNCTION claim_pending_job()
RETURNS JSONB
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_job scan_jobs%ROWTYPE;
  v_lease TEXT;
  v_meta JSONB;
  v_result JSONB;
BEGIN
  SELECT * INTO v_job
  FROM scan_jobs
  WHERE status = 'PENDING'
    AND (
      metadata->>'retry_at' IS NULL
      OR (metadata->>'retry_at')::timestamptz <= NOW()
    )
  ORDER BY scan_priority ASC, created_at ASC
  LIMIT 1
  FOR UPDATE SKIP LOCKED;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  v_lease := gen_random_uuid()::text;
  v_meta := jsonb_set(
    COALESCE(v_job.metadata, '{}'::jsonb),
    '{worker_lease}',
    to_jsonb(v_lease)
  );

  UPDATE scan_jobs
  SET
    status = 'PROCESSING',
    claimed_until = NOW() + INTERVAL '2 minutes',
    metadata = v_meta,
    updated_at = NOW()
  WHERE id = v_job.id;

  v_result = jsonb_build_object(
    'id', v_job.id,
    'user_id', v_job.user_id,
    'repo_full_name', v_job.repo_full_name,
    'repo_hash', v_job.repo_hash,
    'pr_number', v_job.pr_number,
    'pr_commit_sha', v_job.pr_commit_sha,
    'installation_id', v_job.installation_id,
    'dedup_key', v_job.dedup_key,
    'scan_priority', v_job.scan_priority,
    'scan_type', v_job.scan_type,
    'status', 'PROCESSING',
    'metadata', v_meta,
    'created_at', v_job.created_at,
    'updated_at', NOW()
  );

  RETURN v_result;
END;
$$;
