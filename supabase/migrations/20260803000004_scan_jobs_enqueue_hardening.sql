-- Migration: Harden scan_jobs enqueue path
-- Context:
--   1. The client INSERT policy let ANY authenticated user enqueue scan_jobs rows
--      directly via the REST API (bypassing the Next.js plan gate). All legitimate
--      inserts happen server-side with the service role, so the client INSERT
--      policy is unnecessary and is the vector for both job-queue flooding and a
--      command-injection path on the worker (attacker-controlled repo_full_name
--      was shell-interpolated by `git clone`).
--   2. Add a CHECK constraint so repo_full_name is always a well-formed
--      `owner/name` pair, regardless of who inserts or updates the row.

-- Remove the client enqueue policy (previously re-created TO public).
DROP POLICY IF EXISTS "Users can create their own jobs" ON scan_jobs;

-- Format guard: repo_full_name must be `owner/name` using only GitHub-safe chars.
ALTER TABLE scan_jobs DROP CONSTRAINT IF EXISTS scan_jobs_repo_full_name_well_formed;
ALTER TABLE scan_jobs
  ADD CONSTRAINT scan_jobs_repo_full_name_well_formed
  CHECK (repo_full_name ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$');

-- Guard: pr_number, when present, must be a positive integer.
ALTER TABLE scan_jobs DROP CONSTRAINT IF EXISTS scan_jobs_pr_number_positive;
ALTER TABLE scan_jobs
  ADD CONSTRAINT scan_jobs_pr_number_positive
  CHECK (pr_number IS NULL OR pr_number > 0);
