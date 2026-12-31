-- Migration: repository-scan-uploads Storage bucket (P0-4)
-- Date: 2026-09-30
--
-- Private bucket for short-lived repository archives submitted from the CLI /
-- Audit. Lifecycle: upload -> claim -> download -> extract -> scan -> result ->
-- delete. The worker (service role) is the only writer/reader.
--
-- Retention is short and enforced outside Storage:
--   * the worker deletes the object on EVERY terminal path (COMPLETED, FAILED,
--     TIMEOUT, CANCELLED) — never only on the happy path;
--   * rows carry archive_expires_at so a reaper can sweep orphans left by a
--     crashed worker.
--
-- file_size_limit matches the extractor's DEFAULT_LIMITS.maxCompressedBytes
-- (25 MB) in packages/worker/core/intake/secure-archive.js.
-- This migration is additive: it only creates a bucket.

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'repository-scan-uploads',
  'repository-scan-uploads',
  false,
  26214400,
  ARRAY['application/gzip', 'application/x-gzip', 'application/tar', 'application/x-tar', 'application/octet-stream']
)
ON CONFLICT (id) DO UPDATE
  SET public = false,
      file_size_limit = EXCLUDED.file_size_limit,
      allowed_mime_types = EXCLUDED.allowed_mime_types;

-- No storage.objects policies are added: with RLS on storage.objects and no
-- policy for anon/authenticated, only the service role can touch this bucket.
-- If dashboard-direct uploads are ever added, scope a policy to
-- bucket_id = 'repository-scan-uploads' AND auth.uid()::text = (storage.foldername(name))[1].
