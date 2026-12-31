-- Runtime event intake hardening: idempotent writes, bounded evidence, and
-- an atomic received-incident counter. Existing incident rows are preserved.
BEGIN;

ALTER TABLE public.runtime_incidents
  ADD COLUMN IF NOT EXISTS idempotency_key TEXT,
  ADD COLUMN IF NOT EXISTS payload_sha256 TEXT,
  ADD COLUMN IF NOT EXISTS analysis_result JSONB,
  ADD COLUMN IF NOT EXISTS analysis_version TEXT,
  ADD COLUMN IF NOT EXISTS analysis_completed_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS analysis_payload_sha256 TEXT;

ALTER TABLE public.runtime_incidents
  DROP CONSTRAINT IF EXISTS runtime_incidents_payload_size;
ALTER TABLE public.runtime_incidents
  ADD CONSTRAINT runtime_incidents_payload_size
  CHECK (pg_catalog.pg_column_size(sanitized_envelope) <= 131072);
ALTER TABLE public.runtime_incidents
  DROP CONSTRAINT IF EXISTS runtime_incidents_analysis_size;
ALTER TABLE public.runtime_incidents
  ADD CONSTRAINT runtime_incidents_analysis_size
  CHECK (analysis_result IS NULL OR pg_catalog.pg_column_size(analysis_result) <= 32768);

CREATE UNIQUE INDEX IF NOT EXISTS idx_runtime_incidents_host_idempotency
  ON public.runtime_incidents (host_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE OR REPLACE FUNCTION public.increment_runtime_host_incident_count()
RETURNS TRIGGER AS $$
BEGIN
  UPDATE public.runtime_hosts
     SET active_incidents_count = active_incidents_count + 1
   WHERE id = NEW.host_id;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

DROP TRIGGER IF EXISTS runtime_incidents_increment_host_count ON public.runtime_incidents;
CREATE TRIGGER runtime_incidents_increment_host_count
  AFTER INSERT ON public.runtime_incidents
  FOR EACH ROW EXECUTE FUNCTION public.increment_runtime_host_incident_count();

REVOKE ALL ON FUNCTION public.increment_runtime_host_incident_count() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.increment_runtime_host_incident_count() TO service_role;

COMMIT;
