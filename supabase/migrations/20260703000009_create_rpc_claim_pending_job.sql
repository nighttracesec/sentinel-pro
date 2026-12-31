-- Migration: Atomic job claiming RPC for multi-worker safety
-- Date: 2026-07-03
-- Uses SELECT ... FOR UPDATE SKIP LOCKED inside a transaction
-- to guarantee exactly one worker claims each job.

CREATE OR REPLACE FUNCTION claim_pending_job()
RETURNS JSONB
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_job scan_jobs%ROWTYPE;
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

  UPDATE scan_jobs
  SET status = 'PROCESSING', updated_at = NOW()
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
    'metadata', COALESCE(v_job.metadata, '{}'::jsonb),
    'created_at', v_job.created_at,
    'updated_at', NOW()
  );

  RETURN v_result;
END;
$$;
