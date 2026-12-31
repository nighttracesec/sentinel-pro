-- Migration C (ADR-0011): ledger immutability + evolution metadata — NON-DESTRUCTIVE
-- billing_events and security_events become true append-only ledgers:
--   - event_version: schema version of the event shape so event semantics can
--     evolve without ambiguity (e.g. RENEWAL v1 vs v2 in the future).
--   - trace_id: correlates every write of one operation (webhook/cron/manual
--     sync → billing + security + audit) so incidents reconstruct in seconds.
--   - reason: human-readable motivation (admin override, reconciliation, etc.).
--   - Append-only is enforced by a trigger for ALL roles. RLS alone is not
--     enough: service_role bypasses RLS, so only a BEFORE UPDATE/DELETE trigger
--     can guarantee immutability. Corrections are new events (ADMIN_CORRECTION
--     style), never in-place edits.

ALTER TABLE billing_events ADD COLUMN IF NOT EXISTS event_version INT NOT NULL DEFAULT 1;
ALTER TABLE billing_events ADD COLUMN IF NOT EXISTS trace_id TEXT;
ALTER TABLE billing_events ADD COLUMN IF NOT EXISTS reason TEXT;

ALTER TABLE security_events ADD COLUMN IF NOT EXISTS event_version INT NOT NULL DEFAULT 1;
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS trace_id TEXT;
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS reason TEXT;

CREATE OR REPLACE FUNCTION public.enforce_ledger_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'ledger table "%" is append-only: UPDATE/DELETE forbidden', TG_TABLE_NAME;
END;
$$;

DROP TRIGGER IF EXISTS trg_billing_events_append_only ON billing_events;
CREATE TRIGGER trg_billing_events_append_only
  BEFORE UPDATE OR DELETE ON billing_events
  FOR EACH ROW EXECUTE FUNCTION public.enforce_ledger_append_only();

DROP TRIGGER IF EXISTS trg_security_events_append_only ON security_events;
CREATE TRIGGER trg_security_events_append_only
  BEFORE UPDATE OR DELETE ON security_events
  FOR EACH ROW EXECUTE FUNCTION public.enforce_ledger_append_only();
