-- PostgreSQL JSONB adds per-key/value storage overhead beyond request bytes.
-- Keep the database ceiling above the API's 128 KiB wire cap to avoid rejecting
-- valid bounded reports after JSONB conversion.
BEGIN;

ALTER TABLE public.runtime_incidents
  DROP CONSTRAINT IF EXISTS runtime_incidents_payload_size;
ALTER TABLE public.runtime_incidents
  ADD CONSTRAINT runtime_incidents_payload_size
  CHECK (pg_catalog.pg_column_size(sanitized_envelope) <= 262144);

COMMIT;
