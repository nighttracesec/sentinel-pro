-- Migration: Add lease-based job claiming (claimed_until)
-- Date: 2026-07-03
--
-- claimed_until: TIMESTAMPTZ — lease expiration for PROCESSING jobs.
--   Set to NOW() + 2min on claim, extended by heartbeat every 30s.
--   If worker dies, lease expires and recovery picks it up.
--   NULL for non-PROCESSING jobs.

ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS claimed_until TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_scan_jobs_claimed_until ON scan_jobs(claimed_until) WHERE status = 'PROCESSING';

-- Recreate claim_pending_job to set claimed_until on claim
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
  SET
    status = 'PROCESSING',
    claimed_until = NOW() + INTERVAL '2 minutes',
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
    'metadata', COALESCE(v_job.metadata, '{}'::jsonb),
    'created_at', v_job.created_at,
    'updated_at', NOW()
  );

  RETURN v_result;
END;
$$;

-- RPC: extend lease for a PROCESSING job (heartbeat)
CREATE OR REPLACE FUNCTION heartbeat_job(p_job_id UUID)
RETURNS BOOLEAN
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_updated INTEGER;
BEGIN
  UPDATE scan_jobs
  SET claimed_until = NOW() + INTERVAL '2 minutes',
      updated_at = NOW()
  WHERE id = p_job_id
    AND status = 'PROCESSING';

  GET DIAGNOSTICS v_updated = ROW_COUNT;
  RETURN v_updated > 0;
END;
$$;

-- Recreate recover_stuck_jobs to use claimed_until
CREATE OR REPLACE FUNCTION recover_stuck_jobs()
RETURNS INTEGER
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_count INTEGER;
BEGIN
  UPDATE scan_jobs
  SET
    status = 'PENDING',
    claimed_until = NULL,
    metadata = jsonb_set(
      COALESCE(metadata, '{}'::jsonb),
      '{retry_count}',
      to_jsonb(COALESCE((metadata->>'retry_count')::INT, 0) + 1)
    ),
    updated_at = NOW()
  WHERE id = ANY(
    ARRAY(
      SELECT id
      FROM scan_jobs
      WHERE status = 'PROCESSING'
        AND (
          (claimed_until IS NOT NULL AND claimed_until < NOW())
          OR
          (claimed_until IS NULL AND updated_at < NOW() - INTERVAL '5 minutes')
        )
      FOR UPDATE SKIP LOCKED
      LIMIT 100
    )
  );

  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;
