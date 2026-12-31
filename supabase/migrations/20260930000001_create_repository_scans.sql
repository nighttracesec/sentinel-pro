-- Migration: repository_scans queue + RPCs (P0-3)
-- Date: 2026-09-30
--
-- New async job table for hosted repository scans (CLI/Audit -> Cloud).
-- Additive: it does NOT touch or extend scan_jobs, which is frozen by owner
-- decision (see docs/design/scan_jobs_schema_contract_audit.md).
--
-- Status model is exactly PENDING | PROCESSING | COMPLETED | FAILED | CANCELLED.
-- Claiming mirrors the scan_jobs conventions:
--   * SELECT ... FOR UPDATE SKIP LOCKED;
--   * 2-minute lease in claimed_until, extended by heartbeat;
--   * per-claim lease token (worker_lease) so a stale/cancelled worker cannot
--     win a terminal write (same evidence-binding idea as
--     20260703000013_add_worker_lease_claim.sql);
--   * terminal writes are lease-guarded.
--
-- `repository_scans` is a brand-new table, so unlike scan_jobs the lease token
-- is a first-class column instead of a metadata workaround.
--
-- `archive_key` points at the short-lived Storage object (P0-4). It is cleared
-- on every terminal transition so source archives are not retained by default.

DO $$ BEGIN
  CREATE TYPE repository_scan_status AS ENUM (
    'PENDING', 'PROCESSING', 'COMPLETED', 'FAILED', 'CANCELLED'
  );
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS repository_scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'upload',
    status repository_scan_status NOT NULL DEFAULT 'PENDING',
    repo_label TEXT,
    commit_sha TEXT,
    archive_key TEXT,
    archive_bytes BIGINT,
    archive_expires_at TIMESTAMPTZ,
    engine_revision TEXT,
    engine_hash TEXT,
    result JSONB,
    error_message TEXT,
    worker_lease TEXT,
    claimed_until TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE repository_scans ENABLE ROW LEVEL SECURITY;

CREATE INDEX IF NOT EXISTS idx_repository_scans_status ON repository_scans(status);
CREATE INDEX IF NOT EXISTS idx_repository_scans_owner ON repository_scans(owner_id);
CREATE INDEX IF NOT EXISTS idx_repository_scans_created ON repository_scans(created_at);
CREATE INDEX IF NOT EXISTS idx_repository_scans_claim
  ON repository_scans(claimed_until) WHERE status = 'PROCESSING';
CREATE INDEX IF NOT EXISTS idx_repository_scans_pending
  ON repository_scans(created_at) WHERE status = 'PENDING';

-- The owner reads results through the Cloud API, never straight from PostgREST
-- (owner_id is a bearer subject, not necessarily auth.uid()), so there are no
-- anon/authenticated policies. Service role only.
DO $$ BEGIN
  CREATE POLICY "Service role manages repository scans"
    ON repository_scans FOR ALL
    TO service_role
    USING (true)
    WITH CHECK (true);
EXCEPTION
  WHEN duplicate_object THEN NULL;
END $$;

-- RPC: atomically claim the oldest PENDING scan and mint a lease token.
CREATE OR REPLACE FUNCTION claim_repository_scan()
RETURNS JSONB
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_scan repository_scans%ROWTYPE;
  v_lease TEXT;
  v_result JSONB;
BEGIN
  SELECT * INTO v_scan
  FROM repository_scans
  WHERE status = 'PENDING'
  ORDER BY created_at ASC
  LIMIT 1
  FOR UPDATE SKIP LOCKED;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  v_lease := gen_random_uuid()::text;

  UPDATE repository_scans
  SET status = 'PROCESSING',
      worker_lease = v_lease,
      claimed_until = NOW() + INTERVAL '2 minutes',
      started_at = COALESCE(started_at, NOW()),
      updated_at = NOW()
  WHERE id = v_scan.id;

  v_result := jsonb_build_object(
    'id', v_scan.id,
    'owner_id', v_scan.owner_id,
    'source', v_scan.source,
    'status', 'PROCESSING',
    'repo_label', v_scan.repo_label,
    'commit_sha', v_scan.commit_sha,
    'archive_key', v_scan.archive_key,
    'archive_bytes', v_scan.archive_bytes,
    'worker_lease', v_lease,
    'created_at', v_scan.created_at,
    'updated_at', NOW()
  );

  RETURN v_result;
END;
$$;

-- RPC: extend the lease for the current PROCESSING execution only.
CREATE OR REPLACE FUNCTION heartbeat_repository_scan(p_scan_id UUID, p_lease TEXT)
RETURNS BOOLEAN
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_updated INTEGER;
BEGIN
  UPDATE repository_scans
  SET claimed_until = NOW() + INTERVAL '2 minutes',
      updated_at = NOW()
  WHERE id = p_scan_id
    AND status = 'PROCESSING'
    AND worker_lease IS NOT DISTINCT FROM p_lease;

  GET DIAGNOSTICS v_updated = ROW_COUNT;
  RETURN v_updated > 0;
END;
$$;

-- RPC: lease-guarded terminal write. A stale worker whose lease was rotated or
-- whose scan was cancelled cannot complete the row.
CREATE OR REPLACE FUNCTION complete_repository_scan(
  p_scan_id UUID,
  p_lease TEXT,
  p_status TEXT,
  p_result JSONB,
  p_error TEXT
)
RETURNS BOOLEAN
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_updated INTEGER;
BEGIN
  IF p_status NOT IN ('COMPLETED', 'FAILED') THEN
    RAISE EXCEPTION 'invalid terminal status: %', p_status;
  END IF;

  UPDATE repository_scans
  SET status = p_status::repository_scan_status,
      result = p_result,
      error_message = p_error,
      archive_key = NULL,
      archive_expires_at = NULL,
      completed_at = NOW(),
      claimed_until = NULL,
      worker_lease = NULL,
      updated_at = NOW()
  WHERE id = p_scan_id
    AND status = 'PROCESSING'
    AND worker_lease IS NOT DISTINCT FROM p_lease;

  GET DIAGNOSTICS v_updated = ROW_COUNT;
  RETURN v_updated > 0;
END;
$$;

-- RPC: owner-initiated cancel for PENDING/PROCESSING scans. Returns the
-- archive_key the caller must delete from Storage (NULL when none).
CREATE OR REPLACE FUNCTION cancel_repository_scan(p_scan_id UUID, p_owner_id TEXT)
RETURNS TEXT
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_archive_key TEXT;
BEGIN
  UPDATE repository_scans
  SET status = 'CANCELLED',
      archive_key = NULL,
      archive_expires_at = NULL,
      completed_at = NOW(),
      claimed_until = NULL,
      worker_lease = NULL,
      updated_at = NOW()
  WHERE id = p_scan_id
    AND owner_id = p_owner_id
    AND status IN ('PENDING', 'PROCESSING')
  RETURNING archive_key INTO v_archive_key;

  RETURN v_archive_key;
END;
$$;

-- RPC: recovery sweep. Re-queues PROCESSING rows whose lease expired (worker
-- crash, timeout). Bounded batch, SKIP LOCKED for multi-reaper safety.
CREATE OR REPLACE FUNCTION recover_stuck_repository_scans()
RETURNS INTEGER
SECURITY DEFINER
SET search_path = public
LANGUAGE plpgsql
AS $$
DECLARE
  v_count INTEGER;
BEGIN
  UPDATE repository_scans
  SET status = 'PENDING',
      worker_lease = NULL,
      claimed_until = NULL,
      metadata = jsonb_set(
        metadata,
        '{retry_count}',
        to_jsonb(COALESCE((metadata->>'retry_count')::INT, 0) + 1)
      ),
      updated_at = NOW()
  WHERE id = ANY(
    ARRAY(
      SELECT id
      FROM repository_scans
      WHERE status = 'PROCESSING'
        AND claimed_until IS NOT NULL
        AND claimed_until < NOW()
      FOR UPDATE SKIP LOCKED
      LIMIT 100
    )
  );

  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;
