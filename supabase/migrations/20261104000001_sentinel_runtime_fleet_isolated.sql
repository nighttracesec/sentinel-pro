-- ============================================================================
-- Migration: 20261104000001_sentinel_runtime_fleet_isolated.sql
-- Description: Sentinel Runtime Fleet Management & Incident Telemetry
-- Architecture: Strictly isolated tables prefixed with 'runtime_*' to allow
--               effortless decoupling or zero-friction migration to another
--               database or cloud provider in the future.
-- Security: RLS enabled, dedicated host token authentication, tenant isolation.
-- ============================================================================

BEGIN;

-- 1. Table: runtime_hosts
-- Represents enrolled Linux host machines running the Sentinel Runtime agent.
CREATE TABLE IF NOT EXISTS public.runtime_hosts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    host_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    environment TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging', 'development', 'ai_runner')),
    platform_os TEXT NOT NULL DEFAULT 'Linux',
    kernel_version TEXT DEFAULT NULL,
    tetragon_version TEXT DEFAULT NULL,
    runtime_version TEXT DEFAULT NULL,
    status TEXT NOT NULL DEFAULT 'HEALTHY' CHECK (status IN ('HEALTHY', 'DEGRADED', 'DISCONNECTED', 'CONTAINED')),
    active_incidents_count INTEGER NOT NULL DEFAULT 0,
    loss_events_count INTEGER NOT NULL DEFAULT 0,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    revoked_at TIMESTAMPTZ DEFAULT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    CONSTRAINT runtime_hosts_org_host_unique UNIQUE (organization_id, host_id)
);

-- Indexing for high-performance heartbeat lookups by SHA-256 token hash
CREATE INDEX IF NOT EXISTS idx_runtime_hosts_token_hash ON public.runtime_hosts (token_hash) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_runtime_hosts_org_status ON public.runtime_hosts (organization_id, status);
CREATE INDEX IF NOT EXISTS idx_runtime_hosts_heartbeat ON public.runtime_hosts (last_heartbeat_at);

-- 2. Table: runtime_incidents
-- Stores sanitized Incident Intelligence Envelopes pushed by Sentinel Runtime.
CREATE TABLE IF NOT EXISTS public.runtime_incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL,
    host_id UUID NOT NULL REFERENCES public.runtime_hosts(id) ON DELETE CASCADE,
    client_incident_id TEXT NOT NULL,
    actor_type TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK (actor_type IN ('AI_AGENT', 'HUMAN', 'SERVICE', 'WORKLOAD', 'UNKNOWN')),
    actor_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'MEDIUM' CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
    containment_level TEXT NOT NULL DEFAULT 'R0' CHECK (containment_level IN ('R0', 'R1', 'R2', 'R3', 'R4')),
    containment_status TEXT NOT NULL DEFAULT 'OBSERVED' CHECK (containment_status IN ('OBSERVED', 'ACTION_PLANNED', 'ACTION_DISPATCHED', 'ACTION_CONFIRMED', 'ACTION_FAILED', 'ACTION_OUTCOME_UNKNOWN')),
    evidence_record_hash TEXT DEFAULT NULL,
    sanitized_envelope JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.clock_timestamp(),
    CONSTRAINT runtime_incidents_payload_size CHECK (pg_catalog.pg_column_size(sanitized_envelope) <= 32768)
);

CREATE INDEX IF NOT EXISTS idx_runtime_incidents_org ON public.runtime_incidents (organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_runtime_incidents_host ON public.runtime_incidents (host_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_runtime_incidents_severity ON public.runtime_incidents (severity, created_at DESC);

-- 3. Row Level Security (RLS)
ALTER TABLE public.runtime_hosts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.runtime_incidents ENABLE ROW LEVEL SECURITY;

-- Tenants can only see their own hosts
DROP POLICY IF EXISTS runtime_hosts_org_select ON public.runtime_hosts;
CREATE POLICY runtime_hosts_org_select ON public.runtime_hosts
    FOR SELECT TO authenticated
    USING (organization_id = (SELECT auth.uid()));

DROP POLICY IF EXISTS runtime_hosts_org_update ON public.runtime_hosts;
CREATE POLICY runtime_hosts_org_update ON public.runtime_hosts
    FOR UPDATE TO authenticated
    USING (organization_id = (SELECT auth.uid()))
    WITH CHECK (organization_id = (SELECT auth.uid()));

-- Tenants can only see incidents belonging to their organization
DROP POLICY IF EXISTS runtime_incidents_org_select ON public.runtime_incidents;
CREATE POLICY runtime_incidents_org_select ON public.runtime_incidents
    FOR SELECT TO authenticated
    USING (organization_id = (SELECT auth.uid()));

-- Service role has full unconstrained access (used by API routes for token verification)
DROP POLICY IF EXISTS runtime_hosts_service_all ON public.runtime_hosts;
CREATE POLICY runtime_hosts_service_all ON public.runtime_hosts
    FOR ALL TO service_role
    USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS runtime_incidents_service_all ON public.runtime_incidents;
CREATE POLICY runtime_incidents_service_all ON public.runtime_incidents
    FOR ALL TO service_role
    USING (true) WITH CHECK (true);

-- 4. Automatic timestamp updater trigger
CREATE OR REPLACE FUNCTION public.trigger_set_runtime_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = pg_catalog.clock_timestamp();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_runtime_hosts_updated_at ON public.runtime_hosts;
CREATE TRIGGER trg_runtime_hosts_updated_at
    BEFORE UPDATE ON public.runtime_hosts
    FOR EACH ROW
    EXECUTE FUNCTION public.trigger_set_runtime_updated_at();

COMMIT;
