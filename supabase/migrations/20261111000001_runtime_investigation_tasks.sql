BEGIN;

CREATE TABLE IF NOT EXISTS public.runtime_investigation_tasks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  task_id TEXT NOT NULL UNIQUE,
  organization_id UUID NOT NULL,
  host_id UUID NOT NULL REFERENCES public.runtime_hosts(id) ON DELETE CASCADE,
  incident_id UUID NOT NULL REFERENCES public.runtime_incidents(id) ON DELETE CASCADE,
  playbook_id TEXT NOT NULL,
  playbook_version TEXT NOT NULL,
  governance_level TEXT NOT NULL DEFAULT 'L0_PASSIVE_READ' CHECK (governance_level = 'L0_PASSIVE_READ'),
  scope JSONB NOT NULL DEFAULT '{}'::jsonb,
  expected_boot_id TEXT,
  nonce TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','DISPATCHED','COMPLETED','EXPIRED','REJECTED','FAILED','TIMED_OUT')),
  timeout_ms INTEGER NOT NULL CHECK (timeout_ms BETWEEN 250 AND 30000),
  max_output_bytes INTEGER NOT NULL CHECK (max_output_bytes BETWEEN 1024 AND 131072),
  created_by UUID NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  expires_at TIMESTAMPTZ NOT NULL,
  dispatched_at TIMESTAMPTZ,
  lease_expires_at TIMESTAMPTZ,
  attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 3),
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  result_received_at TIMESTAMPTZ,
  execution_duration_ms NUMERIC(12,3),
  output_data JSONB,
  analysis_summary JSONB,
  result_hash TEXT,
  evidence_record_hash TEXT,
  evidence_sequence BIGINT,
  error_code TEXT,
  error_reason TEXT,
  agent_version TEXT,
  CONSTRAINT runtime_investigation_tasks_nonce_hex CHECK (nonce ~ '^[a-f0-9]{32}$'),
  CONSTRAINT runtime_investigation_tasks_result_size CHECK (output_data IS NULL OR pg_catalog.pg_column_size(output_data) <= 180224),
  CONSTRAINT runtime_investigation_tasks_summary_size CHECK (analysis_summary IS NULL OR pg_catalog.pg_column_size(analysis_summary) <= 32768)
);

CREATE INDEX IF NOT EXISTS idx_runtime_tasks_host_pending
  ON public.runtime_investigation_tasks (host_id, created_at)
  WHERE status IN ('PENDING','DISPATCHED');
CREATE INDEX IF NOT EXISTS idx_runtime_tasks_incident
  ON public.runtime_investigation_tasks (incident_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_runtime_tasks_org
  ON public.runtime_investigation_tasks (organization_id, created_at DESC);

ALTER TABLE public.runtime_hosts
  ADD COLUMN IF NOT EXISTS capabilities JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE public.runtime_investigation_tasks ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS runtime_investigation_tasks_org_select ON public.runtime_investigation_tasks;
CREATE POLICY runtime_investigation_tasks_org_select ON public.runtime_investigation_tasks
  FOR SELECT TO authenticated
  USING (organization_id = (SELECT auth.uid()));
DROP POLICY IF EXISTS runtime_investigation_tasks_service_all ON public.runtime_investigation_tasks;
CREATE POLICY runtime_investigation_tasks_service_all ON public.runtime_investigation_tasks
  FOR ALL TO service_role USING (true) WITH CHECK (true);

CREATE OR REPLACE FUNCTION public.claim_runtime_investigation_tasks(
  p_runtime_host_id UUID,
  p_supported_playbooks TEXT[],
  p_limit INTEGER DEFAULT 4
)
RETURNS SETOF public.runtime_investigation_tasks
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
BEGIN
  UPDATE public.runtime_investigation_tasks
     SET status = 'EXPIRED', completed_at = clock_timestamp(), error_code = 'TASK_EXPIRED'
   WHERE host_id = p_runtime_host_id AND status = 'PENDING' AND expires_at <= clock_timestamp();

  UPDATE public.runtime_investigation_tasks
     SET status = CASE WHEN attempt_count >= 3 THEN 'TIMED_OUT' ELSE 'PENDING' END,
         lease_expires_at = NULL,
         completed_at = CASE WHEN attempt_count >= 3 THEN clock_timestamp() ELSE completed_at END,
         error_code = CASE WHEN attempt_count >= 3 THEN 'DELIVERY_LEASE_EXHAUSTED' ELSE error_code END
   WHERE host_id = p_runtime_host_id AND status = 'DISPATCHED' AND lease_expires_at <= clock_timestamp();

  RETURN QUERY
    WITH picked AS (
      SELECT t.id
        FROM public.runtime_investigation_tasks AS t
       WHERE t.host_id = p_runtime_host_id
         AND t.status = 'PENDING'
         AND t.expires_at > clock_timestamp()
         AND t.playbook_id = ANY(COALESCE(p_supported_playbooks, ARRAY[]::TEXT[]))
       ORDER BY t.created_at ASC
       FOR UPDATE SKIP LOCKED
       LIMIT LEAST(GREATEST(COALESCE(p_limit, 1), 1), 4)
    )
    UPDATE public.runtime_investigation_tasks AS t
       SET status = 'DISPATCHED',
           dispatched_at = COALESCE(t.dispatched_at, clock_timestamp()),
           lease_expires_at = clock_timestamp() + INTERVAL '90 seconds',
           attempt_count = t.attempt_count + 1
      FROM picked
     WHERE t.id = picked.id
     RETURNING t.*;
END;
$function$;

REVOKE ALL ON FUNCTION public.claim_runtime_investigation_tasks(UUID, TEXT[], INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.claim_runtime_investigation_tasks(UUID, TEXT[], INTEGER) TO service_role;
GRANT SELECT ON public.runtime_investigation_tasks TO authenticated;
GRANT SELECT, INSERT, UPDATE ON public.runtime_investigation_tasks TO service_role;

COMMIT;
