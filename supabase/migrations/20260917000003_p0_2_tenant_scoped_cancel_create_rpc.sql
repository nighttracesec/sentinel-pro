-- Migration: P0.2 (commit 1) — tenant-scoped repo resolution in cancel_and_create_scan_job
-- Date: 2026-09-17
--
-- PREPARED, NOT APPLIED in the commit-1 execution. This file ships with the
-- code-contract commit but is deployed by the schema step (commit 2) via
-- `supabase db push --lint` / the CI pipeline.
--
-- Why:
--   The previous runner resolved repo_hash with a scalar SELECT by
--   github_full_name alone. Under the CURRENT schema (UNIQUE github_id) that
--   can pick another tenant's row; once repositories becomes
--   UNIQUE(owner_id, github_id), duplicate github_full_name rows are legal and
--   this lookup would raise P0003 (too many rows) on every synchronize.
--
-- Resolution:
--   App-created scan jobs are attributed through the installation that owns the
--   repository. Resolving on (github_full_name, installation_id) keeps the
--   lookup single-row per installation.
--
-- Fail-closed contract:
--   If no repository row matches, v_repo_hash stays NULL and the inserted job
--   carries a NULL repo_hash. This is the documented state (never pick an
--   arbitrary row, never fabricate a hash). The worker/baseline paths simply
--   match nothing for repo_hash = NULL, matching createScanJob's behavior when
--   repository attribution is unavailable.
--
-- Preserved (unchanged): atomic cancel + create (TX#7), dedup_key semantics,
-- reactivation of CANCELLED/FAILED rows, status/lease/worker behavior,
-- SECURITY DEFINER + search_path, return shape { id, status, suppressed }.

CREATE OR REPLACE FUNCTION cancel_and_create_scan_job(
  p_repo_full_name TEXT,
  p_pr_number BIGINT,
  p_commit_sha TEXT,
  p_installation_id BIGINT,
  p_scan_priority TEXT,
  p_scan_type TEXT,
  p_user_id TEXT
)
RETURNS JSONB
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_dedup_key TEXT := p_repo_full_name || '#' || p_commit_sha;
  v_repo_hash TEXT;
  v_existing scan_jobs%ROWTYPE;
  v_job scan_jobs%ROWTYPE;
  v_meta JSONB := jsonb_build_object('source', 'github_app_webhook', 'event', 'pull_request');
  v_active TEXT[] := ARRAY['PENDING', 'PROCESSING', 'COMPLETED'];
BEGIN
  -- P0.2 (commit 1): tenant-scoped resolution. Installing-repo rows are owned
  -- per installation; a bare github_full_name lookup could pick another tenant's
  -- row (or raise P0003 once (owner_id, github_id) makes per-tenant rows legal).
  SELECT id INTO v_repo_hash
  FROM repositories
  WHERE github_full_name = p_repo_full_name
    AND installation_id = p_installation_id;

  -- 1) Single active execution per PR: cancel any live scan of this PR.
  UPDATE scan_jobs
  SET status = 'CANCELLED',
      claimed_until = NULL,
      updated_at = NOW()
  WHERE repo_full_name = p_repo_full_name
    AND pr_number = p_pr_number
    AND status IN ('PENDING', 'PROCESSING');

  -- 2) Dedup on repo#sha (mirrors createScanJob): live scans suppress a re-push;
  --    CANCELLED/FAILED rows are reactivated in place (dedup_key UNIQUE).
  SELECT * INTO v_existing
  FROM scan_jobs
  WHERE dedup_key = v_dedup_key;

  IF NOT FOUND THEN
    INSERT INTO scan_jobs (
      user_id, repo_full_name, repo_hash, pr_number, pr_commit_sha,
      installation_id, scan_priority, scan_type, status, metadata, dedup_key
    ) VALUES (
      p_user_id, p_repo_full_name, v_repo_hash, p_pr_number, p_commit_sha,
      p_installation_id, p_scan_priority, p_scan_type, 'PENDING', v_meta, v_dedup_key
    )
    RETURNING * INTO v_job;

    RETURN jsonb_build_object('id', v_job.id, 'status', v_job.status, 'suppressed', false);
  END IF;

  IF v_existing.status = ANY(v_active) THEN
    RETURN jsonb_build_object('id', v_existing.id, 'status', v_existing.status, 'suppressed', true);
  END IF;

  -- CANCELLED/FAILED row for the same SHA: reactivate in place.
  UPDATE scan_jobs
  SET user_id = p_user_id,
      repo_full_name = p_repo_full_name,
      repo_hash = v_repo_hash,
      pr_number = p_pr_number,
      pr_commit_sha = p_commit_sha,
      installation_id = p_installation_id,
      scan_priority = p_scan_priority,
      scan_type = p_scan_type,
      status = 'PENDING',
      metadata = v_meta,
      claimed_until = NULL,
      error_message = NULL,
      updated_at = NOW()
  WHERE id = v_existing.id
  RETURNING * INTO v_job;

  RETURN jsonb_build_object('id', v_job.id, 'status', v_job.status, 'suppressed', false);
END;
$$;