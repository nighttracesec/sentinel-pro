-- Migration: Create intelligence_events table
-- Date: 2026-05-29
-- Context: The migration 20260427010000_add_scan_jobs.sql added
--          intelligence_events to the supabase_realtime publication
--          but the table was never created, causing Realtime errors.
--          This migration creates the table that the worker, janitor,
--          and diagnostic scripts all reference.

CREATE TABLE IF NOT EXISTS intelligence_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL,
    repo_hash TEXT,
    event_hash TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'FORENSIC_SCAN',
    pattern TEXT,
    risk_score REAL DEFAULT 0,
    confidence REAL DEFAULT 0,
    is_baseline BOOLEAN DEFAULT FALSE,
    origin TEXT,
    metadata JSONB DEFAULT '{}',
    timestamp TIMESTAMPTZ DEFAULT NOW(),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_intelligence_events_user ON intelligence_events (user_id);
CREATE INDEX IF NOT EXISTS idx_intelligence_events_repo ON intelligence_events (repo_hash);
DO $$ BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'intelligence_events' AND column_name = 'timestamp'
    ) THEN
        CREATE INDEX IF NOT EXISTS idx_intelligence_events_ts ON intelligence_events (timestamp);
    END IF;
END $$;

ALTER TABLE intelligence_events ENABLE ROW LEVEL SECURITY;

DO $$ BEGIN
    CREATE POLICY "Users can view their own intelligence events"
        ON intelligence_events FOR SELECT
        TO authenticated
        USING (auth.uid() = user_id);
EXCEPTION
    WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    ALTER PUBLICATION supabase_realtime ADD TABLE intelligence_events;
EXCEPTION
    WHEN duplicate_object THEN NULL;
END $$;
