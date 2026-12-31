# Cloud Hosted-Scan P0 Status

Updated: 2026-10-01

Order is fixed: WORKER -> repository_scans -> storage -> repository scan API ->
cloud-client -> Audit CloudProvider -> hosted/local parity -> public-release
gate (BLOCKER 0) -> MCP -> sentinel-triage -> autopsia de los 21 -> campaña 50+.
Do not start MCP/triage until hosted e2e works.

## Recorded invariants

- `LOCAL_WORKER_STARTUP = PASS` (module-load + boot to env check, exit 1).
- `PRODUCTION_WORKER_PARITY = UNKNOWN` (no Render credentials locally; not
  declared PASS).
- No SQLite backend for production auth. No source archive retained by default.
- Hosted envelope == local provider envelope (`executionComplete`,
  `coverageKnown`, `coverageUnknown`, `filesScanned`, `filesFailed`,
  `alertsSeen`, `alertsEnrichFailed`, `engineRevision`, `engineHash`, `signals`).
- Unversioned routes only; no invented `/api/v1`.

## Progress

| # | Item | State |
|---|------|-------|
| P0-1 | Worker ESM fix + module-load verification | DONE |
| P0-2 | api_tokens Supabase migration + Supabase code port (async) | DONE (migrations NOT APPLIED) |
| P0-3 | repository_scans migration + RPCs | DONE |
| P0-4 | repository-scan-uploads bucket | DONE (worker cleanup integrated) |
| P0-5 | secure-archive extractor | DONE (27/27) |
| P0-6/7 | repository scan API + worker integration | DONE (e2e unverified; needs infra) |
| P0-8 | cloud-client repository scan | DONE (39/39 tests) |
| P0-9 | HostedCloudProvider | IMPLEMENTED in `sentinel-audit` (`adapters/hosted.js`); e2e UNVERIFIED (no creds) |
| P0-10 | LOCAL vs HOSTED parity | Key-set + finding-shape parity tested (fake client); real hosted parity UNVERIFIED |
| P0-11 | integration failure tests | DONE with fake transport (20 cases); real-Cloud integration pending creds |
| P0-12 | public-release-audit BLOCKER 0 | TODO |
| P0-13 | autopsia de los 21 | BLOCKED on hosted e2e |

## Artifacts added this session

- `supabase/migrations/20260930000000_create_api_tokens.sql`
- `supabase/migrations/20260930000001_create_repository_scans.sql`
- `supabase/migrations/20260930000002_repository_scan_uploads_bucket.sql`
- `supabase/migrations/20260930000003_create_investigation_sessions.sql` (P0-2b)
- `src/lib/auth/api-token-store.ts` (env-selected backend; prod Supabase, local SQLite, fail-closed)
- `src/lib/auth/api-tokens.ts` (policy kept here; now an async facade over the store)
- `src/lib/auth/intelligence-auth.ts` (`resolveIntelligenceCallerSafe`: 401 bad cred / 503 backend down)
- `docs/CLOUD-API-CONTRACT.md` (public API single source of truth)
- `scripts/verify-cloud-p0-2-3-4.sql` (behavioral block runs in a rolled-back tx)
- `src/__tests__/infra/cloud_p0_migrations.test.ts` (10/10 offline contract tests)
- `src/lib/scanner/repository_scan_service.ts` (validation + Storage upload + row)
- `src/app/api/scan/repository/route.ts` (POST 202)
- `src/app/api/scan/repository/[scanId]/route.ts` (GET status)
- `src/app/api/scan/repository/[scanId]/result/route.ts` (GET result, COMPLETED only)
- `packages/worker/queue/repository-scan-queue.js` (RPC-backed claim/heartbeat/complete + Storage)
- `packages/worker/repository-scan-envelope.js` (public envelope, allowlisted signals)
- `packages/worker/repository-scan-processor.js` (download/extract/scan/cleanup)
- worker tests: `repository-scan-envelope.test.js` + `repository-scan-processor.test.js` (9/9)
- `src/__tests__/infra/repository_scan_service.test.ts` (12/12)

## Hosted provider (sentinel-audit, P0-9/10/11)

- `workflow/archive.js` — dependency-free deterministic tar.gz packer (POSIX
  ustar + hand-written RFC 1952 gzip). Sorted entries, zeroed mtime/uid/gid,
  symlinks skipped and reported, escaping paths dropped, cap breach throws.
  Wipe-on-submit: the packed buffer is zeroed as soon as it leaves the process.
- `adapters/hosted.js` — `runHostedCloud`: resolves `@sentinel/cloud-client`,
  packs the pinned checkout, submits, polls, persists `cloud/raw.json`
  (`mode:'hosted'`), normalizes. It owns no HTTP/auth/URL logic and never
  throws into the pipeline: every failure becomes an ERROR envelope. The bearer
  token never reaches an artifact, note, or error (`scrub`).
- `adapters/normalize.js` — shared `normalizeCloudSignals` for local and hosted,
  so parity is a property of one transform, not two copies.
- Pipeline: `options.provider === 'cloud'` selects `adapters.hosted`; everything
  downstream (routing, specialists, correlation, report) is unchanged.
- Preflight: `checkHostedHealth` is filesystem/env-only (no socket) and gates on
  `policies.hosted.enabled === true`, a resolvable client, a base URL and a
  token. A hosted run is refused, never silently downgraded to local.
- CLI: `run --cloud [--api <url>]`; `--provider local|cloud`; a conflicting
  `--cloud --provider …` is rejected. No `--api-token` (argv is unsafe).
- Envelope parity: hosted coverage key set now matches the local provider
  (`alertsFailed`, `engineFilesScannedReported` aliases included);
  `coverageUnknown` is the exact inverse of `coverageKnown`.
- Tests: `test/archive.test.js` (10) + `test/hosted-provider.test.js` (20,
  including the 18 P0-11 failure/parity cases and the buffer-wipe assertion).
  Real-Cloud integration is still pending credentials.

## Plan capability contradiction (resolved)

`PRO` declared `remote_scan: true` while `apiAccess: false` and
`API_REQUESTS_PER_MONTH: 0`. `buildCapabilitiesEnvelope` derived `remote_scan`
purely from `apiAccess`, so PRO could never remote-scan, and the quota gate
(`checkApiQuota`, limit 0) returned a permanent 429 — a hidden inconsistency.

Decision (canonical source = the plan's behavioral flags):
- `PRO.remote_scan = false` — a remote hosted scan is billed as a pulse and PRO
  has no pulses; PRO keeps manual PR + baseline scanning.
- `buildCapabilitiesEnvelope` now derives `remote_scan = caps.remote_scan === true
  && hasApiAccess`, so the declared flag is authoritative and apiAccess is a floor.
- Guard test: no plan may declare `remote_scan` without `apiAccess` and a nonzero
  `API_REQUESTS_PER_MONTH`; the envelope flag is asserted per plan.

## Open notes

- All bearer routes call `resolveIntelligenceCallerSafe` (awaited): bad/missing
  credential → 401, unreachable auth backend → 503. On Vercel the token store is
  Supabase and `getDb()` is never called (fail-closed, no SQLite fallback).
- Hosted e2e is UNVERIFIED: no Supabase credentials / engine locally, so the
  engine output shape is not yet confirmed against the envelope allowlist.
- P0-2b moved api-tokens to async and touched routes + auth/investigation test
  suites; `tsc` is clean and the full suite is green except 3 failures that live
  in **untracked** `src/__tests__/b5/` benchmark artifacts (not HEAD).
- `investigation_sessions` (INV-19) is now Supabase-backed via migration
  `20260930000003` (PREPARED, NOT APPLIED); the prod bearer budget depends on it.
- Migrations are tracked in git (60 files); the earlier "gitignored" claim was
  wrong.
- Freeze date "08-11-2026" in scan_jobs doc is ambiguous; use ISO (2026-08-11).
