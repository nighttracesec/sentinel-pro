-- Fix: Add missing repo_hash to scan_jobs which caused silent insert failures
ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS repo_hash TEXT;
