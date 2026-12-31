# ADR-0013: Supabase Persistence Closure — Verified State & Code-First Cutover

## Status

Accepted — **diagnosis-first; documentation of the live state (2026-09-16)**.
Supersedes the earlier draft of this ADR whose "Verified state" table conflated
*"migration applied"* with *"table exists in Supabase"*. The live inventory
below is the authoritative baseline going forward. No `MIGRATION_PHASE`
amendment and no route changes are authorized by this ADR itself; each flip is a
separate reviewed change per the Decision section.

## Context

An external audit (GPT) claimed Supabase migrations were incomplete: missing
`repositories.visibility`, `finding_feedback.verdict` mismatches, missing
`daily_scan_logs` and `shared_access_*` tables, and a presumed SQLite-only
webhook side. Two independent verifications on 2026-09-16 refute the "schema
desync" thesis:

1. `npx supabase migration list` against the live project
   (`qjzonyoaxjrxklbvumdi`, "Sentinel"): **52/52 migrations applied,
   Local == Remote on every row**, including the `20260703*` and `202608*`
   families (`visibility`, `baseline_risk`, `daily_scan_logs`,
   `finding_feedback.verdict`, webhook idempotency, cron locks, on-auth trigger).
2. Live DB inventory via PostgREST (service role, `select=*&limit=0` + OpenAPI
   definitions): the schema was probed table by table against production.

**Conclusion: the database is healthy. The gap is code-side.** `MIGRATION_PHASE`
in `src/lib/db/index.ts` still routes most domains to SQLite even though the
Supabase infrastructure for 8/14 tables already exists — and, more precisely,
**6 tables the code treats as SQLite are NOT created in Supabase at all (404)**.
There is therefore no general schema migration to run; the work is a focused
**code-first persistence closure** that only *creates* those 6 tables where they
are real product persistence.

## Verified state (live inventory, 2026-09-16)

### A. MIGRATION_PHASE (code) vs Supabase live

| Table | Phase in code | Supabase live |
|---|---|---|
| `profiles` | `dual` | ✅ exists |
| `usage_logs` | `dual` | ✅ exists |
| `daily_scan_logs` | `dual` | ✅ exists (RLS + index) |
| `audit_logs` | `supabase` | ✅ exists |
| `repositories` | `sqlite` | ✅ exists (visibility, baseline_risk, baseline_breakdown) |
| `scan_jobs` | `sqlite` | ✅ exists |
| `finding_feedback` | `sqlite` | ✅ exists (verdict: text) |
| `webhook_events` | `sqlite`-spill | ✅ exists |
| `security_events` | n/a (event log) | ✅ exists |
| `scan_cache` | `sqlite` | ❌ NOT created (404) |
| `shared_access` | `sqlite` | ❌ NOT created (404) |
| `shared_access_logs` | `sqlite` | ❌ NOT created (404) |
| `scan_runs` | `sqlite` | ❌ NOT created (404) |
| `scan_findings` | `sqlite` | ❌ NOT created (404) |
| `pr_outcomes` | `sqlite` | ❌ NOT created (404) |

Supabase live total: **14 tables** (repositories, scan_jobs, security_events,
daily_scan_logs, profiles, webhook_events, finding_feedback, usage_logs,
cron_locks, ip_blocks, app_installations, billing_events, intelligence_events,
audit_logs) + 12 consumer RPCs (claim/recover jobs, cron locks, webhook
idempotency, usage increment, heartbeat).

### B. Row counts (production is tiny)

| Table | Rows |
|---|---|
| `repositories` | 2 |
| `scan_jobs` | 12 |
| `security_events` | 0 |
| `daily_scan_logs` | 2 |
| `profiles` | 1 |
| `webhook_events` | 0 |
| `finding_feedback` | 0 |
| `usage_logs` | 1 |
| `cron_locks` | 0 |
| `ip_blocks` | 0 |
| `app_installations` | 0 |
| `billing_events` | 0 |
| `intelligence_events` | 12 |
| `audit_logs` | 17 |

**This is the optimal window to finish the cutover:** no large dataset, no
in-flight migration of hundreds of thousands of records, no millions of jobs.

### C. Enums and RPCs present in Supabase

- `job_status_enum` → PENDING / PROCESSING / COMPLETED / FAILED (`scan_jobs.status`)
- `risk_level_enum` → LOW / MEDIUM / HIGH / CRITICAL (`intelligence_events.risk_level`)
- RPCs: `claim_pending_job`, `cancel_and_create_scan_job`, `heartbeat_job`,
  `recover_stuck_jobs`, `claim_webhook_event`, `finish_webhook_event`,
  `recover_stuck_webhook_events`, `acquire_cron_lock`, `release_cron_lock`,
  `increment_daily_scan`, `increment_usage_counter`, `rls_auto_enable`.

### D. Code-side consumers still on SQLite

- `src/app/**` no longer imports `local-db` directly (grep clean).
- Remaining SQLite consumers: `src/lib/{access-share,audit-log,csrf,repo-ownership}.ts`
  and `src/lib/local-db.ts`.
- The dual-store adapter already exists and is concurrency-tested; the
  infrastructure for the change is in place.

### E. Runtime landscape (2026-09-16)

- **Render** `sentinel-cloud-main` is LIVE from `main` (auto-deploy). This is the
  only production web runtime for Cloud.
- **Railway** worker deploy is deactivated indefinitely (was already failing 5
  deploys on a stale `RAILWAY_TOKEN`; superseded by Render).
- **Vercel** deploy step is best-effort in CI (`continue-on-error`); the
  `VERCEL_TOKEN` in GitHub is stale/expired, so Vercel is not currently producing
  traffic. Before any SQLite removal, confirm Render is the only runtime that
  imports Cloud persistence (avoid maintaining dead infra). Vercel's ephemeral
  `/tmp` (stateless) is a further argument for Supabase as source of truth.

## Decision

**No general schema migration.** Proceed as a code-first persistence closure:

1. **Schema reconciliation: DONE.** 52/52 applied and synced;
   `supabase db push --include-all` is a no-op; keep the CI sync step as a guard.
2. **Confirm domain contracts.** For each domain, list exactly which tables the
   code needs (reader/writer path per consumer).
3. **Create the 6 missing tables — only where real product persistence.**
   For `scan_cache`, `shared_access`, `shared_access_logs`, `scan_runs`,
   `scan_findings`, `pr_outcomes`: diff the SQLite contract ↔ code reads/writes
   ↔ expected Supabase schema, then add migrations. Do **not** create tables that
   are transient/by design (e.g. ephemeral caches, or domains that double as
   event logs) unless the parity gate below demands them.
4. **Flip `MIGRATION_PHASE`: `sqlite → dual → supabase`** per domain, in this
   order: `repositories`, `scan_jobs`, `scan_cache`; then `finding_feedback`,
   `shared_access`, `shared_access_logs`; then `scan_runs`, `scan_findings`,
   `pr_outcomes`. Each flip is a separate commit with a parity gate (column + row
   count on both stores) and success/failure idempotency (re-entry safe; precise,
   not best-effort).
5. **Verify read/write** per flipped domain (both paths, tenant-scoped).
6. **Verify ownership/RLS** — `owner_id`/`user_id` semantics match ADR-0011
   (UUID + `github_id`); RLS policies on every newly created table.
7. **Verify concurrency/idempotency** — the shared adapter's concurrency tests
   must pass for the new stores; job claiming stays atomic (no double-claim).
8. **Keep SQLite until parity is PROVEN.** For each migrated domain, demonstrate
   `SQLite count == Supabase count` **and** `SQLite semantic result == Supabase
   semantic result` (especially `scan_jobs`, `repositories`, `usage`,
   `shared_access`, `finding_feedback`). Only after that, remove residual SQLite
   writes.
9. **Only then evaluate removing** `better-sqlite3` / `local-db` — as a separate,
   final PR, and only after confirming Render is the sole importing runtime.

## Consequences

- **Positive:** one source of truth (Supabase) for the Cloud SaaS; RLS
  enforceable everywhere; durable across stateless Vercel/Render restarts;
  audit/lookup paths simplify; tiny dataset makes the cutover low-risk now.
- **Negative/Risk:** dual-write adds short-lived overhead while the fallback is
  retained; `csrf`/`repo-ownership` paths must be proven against Supabase reads
  before their SQLite fallbacks go; the 6 missing tables must be modeled
  correct-first (contract diff) rather than copy-pasted — they were never live.
- **Not in scope:** product-v2 halves (canonical worker arbitration, cloud-v2 P0
  gate, profiler) and Sentinel-X H6A.2 are unaffected; this ADR is purely the
  persistence cutover.

## Follow-up

- FLIP-1 (`repositories`, `scan_jobs`, `scan_cache`) as a single reviewed PR with
  a parity gate before the read path switches.
- Track separately (not blockers): stale `sentinel-cloud` (master) Render service
  cleanup, 5 dependabot PRs base `master`, and confirming Render-only as the
  Cloud runtime before SQLite teardown.