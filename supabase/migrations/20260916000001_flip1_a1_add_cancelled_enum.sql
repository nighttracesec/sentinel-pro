-- Migration: FLIP-1 FASE A1 — add CANCELLED to job_status_enum
-- Date: 2026-09-16
-- Decision: resolve blocking semantic difference #3 from FLIP1-CONTRACT-AUDIT.json.
-- The GitHub App webhook and the RPC cancel_and_create_scan_job set
-- status='CANCELLED', which was missing from the live enum (22P02 in runtime).
ALTER TYPE job_status_enum ADD VALUE IF NOT EXISTS 'CANCELLED';