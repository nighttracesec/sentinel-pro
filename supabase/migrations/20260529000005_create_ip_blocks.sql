-- WAF IP blocking and graduated penalty tracking
-- Managed primarily via SQLite (src/lib/ip-block.ts)
-- This Supabase table provides persistence across regions/scaling

CREATE TABLE IF NOT EXISTS ip_blocks (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  ip TEXT NOT NULL,
  violations INTEGER NOT NULL DEFAULT 1,
  blocked_until TIMESTAMPTZ,
  last_violation TIMESTAMPTZ NOT NULL DEFAULT now(),
  reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(ip)
);

-- Index for fast IP lookups
CREATE INDEX IF NOT EXISTS idx_ip_blocks_ip ON ip_blocks(ip);
CREATE INDEX IF NOT EXISTS idx_ip_blocks_blocked_until ON ip_blocks(blocked_until);

-- Enable RLS but only allow service_role access
ALTER TABLE ip_blocks ENABLE ROW LEVEL SECURITY;

-- Only service_role can manage ip_blocks
CREATE POLICY "ip_blocks_service_role_only" ON ip_blocks
  FOR ALL
  TO service_role
  USING (true)
  WITH CHECK (true);

-- Notify on auto-block
CREATE OR REPLACE FUNCTION notify_ip_block()
RETURNS trigger AS $$
BEGIN
  IF NEW.blocked_until IS NOT NULL THEN
    PERFORM pg_notify('ip_blocked', json_build_object('ip', NEW.ip, 'violations', NEW.violations, 'blocked_until', NEW.blocked_until)::text);
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_notify_ip_block ON ip_blocks;
CREATE TRIGGER trg_notify_ip_block
  AFTER INSERT OR UPDATE OF blocked_until ON ip_blocks
  FOR EACH ROW
  EXECUTE FUNCTION notify_ip_block();
