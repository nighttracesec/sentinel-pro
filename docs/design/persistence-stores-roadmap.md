# Persistence Stores Roadmap

Status: **Design accepted — Phase 1 (repositories-store) shipped.** Phases 2-3 are
scoped here; execution is deferred until the remediation tracks of the Layer 4 audit
are complete.

Context: `docs/backend-architecture-audit.md`, Layer 4 findings (4.3, 4.4).

## Problem

Raw SQL against `profiles` and `scan_jobs` is scattered across routes:

- `profiles`: **~15 copies** of the tier read, **7 variants** of the upsert, touched by
  **19 files** (billing webhook, change-plan, admin/stats, forensics/analyze, crons, auth).
- `scan_jobs`: **17 files**, including direct `INSERT`, `UPDATE`, `DELETE` and list
  queries with hand-rolled JSON metadata and duplicated status logic.
- Each call site re-decides SQLite vs Supabase (dual-write phase) locally, which produced
  the divergent `repositories` lookups fixed by `repositories-store.ts`.

The goal is a **single store per aggregate** (SBEP applied to data): one file owns the
schema knowledge and the SQLite↔Supabase split; routes call typed functions, never
`db.prepare(...)` for these tables.

## Store contract

Every store in `src/lib/db/stores/`:

- exports only async, typed functions (no raw SQL leaks through).
- internally uses `isSqlite`/`isSupabase`/`getAdmin` from `@/lib/db` (single source of truth for phase).
- swallows Supabase errors only as best-effort fallback to SQLite (never silently drops the write when SQLite is authoritative).
- is covered by `src/__tests__/db/<store>.test.ts` against an in-memory SQLite with the real schema.

## Phase 1 — repositories-store (DONE)

`src/lib/db/stores/repositories-store.ts` shipped and adopted:

- `findOwnedRepo` (case-insensitive), `findOwnedRepoById`, `countReposByOwner`, `upsertRepository`.
- Routes migrated: `repo-ownership`, `repos`, `security-contract`, `plan-gate` (repo limit),
  `access/share`, `access/[token]/activity`, `access/[token]/collaborators`.
- Tests: `src/__tests__/db/repositories-store.test.ts` + updated `repo-ownership.test.ts`.
- Note: SQLite lookup is now case-insensitive (`LOWER()`) — intentional behavior change.

## Phase 2 — profile-store hardening

`src/lib/db/stores/profile-store.ts` already exists with `getProfileTier`,
`getProfileField`, `upsertProfile`. Remaining work:

1. Standardize all tier reads on `getProfileTier` and delete the ~15 inline copies.
   Known call sites to migrate: `plan-gate` (`getProfileTier` already used), billing
   webhook, change-plan, admin/stats, forensics/analyze, cron/expiry, cron/downgrades,
   access/[token] routes.
2. Collapse the 7 `INSERT ... ON CONFLICT DO UPDATE` variants into `upsertProfile`.
3. Restrict column access: the current `getProfileField` interpolates a caller-controlled
   column into SQL. Replace with explicit getters (`getSubscriptionEnd`, `getPaypalId`,
   `getScheduledTier`) to eliminate injection surface and keep the guardrail cheap.
4. Extend `upsertProfile` to write `subscription_start/end`/`scheduled_tier` atomically
   (single statement) so partial updates cannot strand a half-applied plan change.

Files affected: `src/app/api/billing/*`, `src/app/api/cron/*`, `src/app/api/admin/stats`,
`src/app/api/forensics/analyze`, `src/app/api/access/*`, `src/lib/plan-gate.ts`.

## Phase 3 — scan-jobs store (NEW)

New `src/lib/db/stores/scan-jobs-store.ts`. Operations derived from current call sites:

| Operation | Notes |
|---|---|
| `createScanJob` | the INSERT in `forensics/analyze:160`; dedup handled inside (UNIQUE → existing row). |
| `findJobByDedupKey` | used by `forensics/analyze:171` for the `alreadyQueued` path. |
| `updateJobMetadata` | `UPDATE ... SET metadata, updated_at` (`analyze:209`). |
| `completeScanJob` | `UPDATE ... SET status, metadata, updated_at` (`analyze:395`). |
| `findPreviousBaseline` | `analyze:222`. |
| `pinJob` / `setUserNote` | `scan-jobs/route.ts:20,23` (owner-scoped). |
| `deleteJob` / `deleteJobsByRepoHash` | `forensics/delete:30,37` (owner-scoped). |
| `deleteJobsByUser` | `account/delete:113`, `cron/downgrades:142` (retention purge). |
| `listJobsForToken` | `access/[token]/jobs:35`. |
| `listJobsForTrends` | `dashboard/trends:42`. |
| `jobOwnedByUser` | `forensics/feedback:38`. |

Consolidating these removes ~20 raw statements, centralizes the metadata JSON encoding
(use `fromSupabaseJson`/`toSupabaseJson`), and gives one place to enforce owner scoping.

Files affected: `src/app/api/forensics/*`, `src/app/api/scan-jobs`, `src/app/api/account/delete`,
`src/app/api/access/[token]/jobs`, `src/app/api/dashboard/trends`, `src/app/api/cron/downgrades`.

## Sequencing

- Phase 2 first: small surface, kills a real injection smell (`getProfileField`), and
  everything downstream reads a single tier function.
- Phase 3 second: purely mechanical, no behavior change, enables a future
  `scan_jobs` dual-write (outbox) without touching routes.
- Do NOT migrate `audit_logs`, `usage_logs`, `scan_cache` in this pass — they already
  have stores or are in a different phase and out of scope for Layer 4.

## Verification

- Per phase: `npx vitest run src/__tests__/db src/__tests__/billing` green before and after.
- Full regression: `npx vitest run` (59+ files / 1200+ tests) and `npx tsc --noEmit`.
- No raw `db.prepare` for `profiles`/`scan_jobs` may remain outside `src/lib/db/stores/`
  (enforceable by extending the architectural test).
