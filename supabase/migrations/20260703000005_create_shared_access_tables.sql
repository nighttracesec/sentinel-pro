-- Migration: Create shared_access and shared_access_logs tables
-- Date: 2026-07-03
-- Existed only in SQLite (src/lib/local-db.ts). Added to Supabase.

CREATE TABLE IF NOT EXISTS shared_access (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  repo_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  expires_at TIMESTAMP WITH TIME ZONE,
  is_active BOOLEAN DEFAULT TRUE,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS shared_access_logs (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  access_id UUID NOT NULL REFERENCES shared_access(id) ON DELETE CASCADE,
  guest_user_id TEXT NOT NULL,
  guest_name TEXT,
  guest_avatar TEXT,
  ip_address TEXT,
  last_action TEXT DEFAULT '',
  last_action_at TIMESTAMP WITH TIME ZONE,
  last_active_at TIMESTAMP WITH TIME ZONE,
  last_login_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
  failed_attempts INTEGER DEFAULT 0,
  locked_until TIMESTAMP WITH TIME ZONE,
  is_online BOOLEAN DEFAULT FALSE,
  total_views INTEGER DEFAULT 0,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

ALTER TABLE shared_access ENABLE ROW LEVEL SECURITY;
ALTER TABLE shared_access_logs ENABLE ROW LEVEL SECURITY;

CREATE POLICY "shared_access_owner" ON shared_access
  FOR ALL
  TO authenticated
  USING (auth.uid() = owner_id)
  WITH CHECK (auth.uid() = owner_id);

CREATE POLICY "shared_access_logs_owner" ON shared_access_logs
  FOR SELECT
  TO authenticated
  USING (
    EXISTS (
      SELECT 1 FROM shared_access
      WHERE shared_access.id = shared_access_logs.access_id
      AND shared_access.owner_id = auth.uid()
    )
  );

CREATE INDEX IF NOT EXISTS idx_shared_access_owner ON shared_access(owner_id);
CREATE INDEX IF NOT EXISTS idx_shared_access_logs_guest ON shared_access_logs(guest_user_id);
CREATE INDEX IF NOT EXISTS idx_shared_access_logs_access ON shared_access_logs(access_id);
