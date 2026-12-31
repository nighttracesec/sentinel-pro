CREATE TABLE IF NOT EXISTS scan_cache (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  repo_full_name TEXT NOT NULL,
  commit_hash TEXT NOT NULL,
  pr_number INTEGER,
  report_json JSONB NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(repo_full_name, commit_hash)
);
ALTER TABLE scan_cache ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Users can view own scan cache" ON scan_cache FOR SELECT USING (true);
CREATE POLICY "Service role can manage scan cache" ON scan_cache FOR ALL USING (auth.role() = 'service_role');
