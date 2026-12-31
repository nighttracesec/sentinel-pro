# Transaction Safety Inventory

Design document for Track E of the backend audit. Source findings: `docs/backend-architecture-audit.md` §4.3–4.4. This is an inventory + remedy design only — **no code changes, no commits**; implementation is a later milestone.

## Context

There is no `BEGIN/COMMIT/ROLLBACK` anywhere; the only atomicity primitive in use is `db.transaction()` (better-sqlite3) at a handful of call sites, and none spans a SQLite+Supabase dual write.

Two independent stores means **distributed transactions are NOT available** (SQLite is a local file DB, Supabase is a remote Postgres). The correct primitives are therefore:

- **Single-store atomicity**: `db.transaction()` for any multi-statement SQLite sequence (all-or-nothing on the local DB).
- **Idempotency keys**: a stable business key (e.g. billing event-id, GitHub delivery-id, `dedup_key`) that makes a retried/duplicated operation a no-op. Used where compensation is impossible.
- **Outbox / replay**: persist the intent durably in one store, then fan out to the other; a reconciler replays until acknowledged. Used for cross-store dual writes.
- **Ordered retry with failure propagation**: for a dual write, put the operation whose failure is recoverable first, and the one that must not be lost last — then **do not swallow** the critical side; surface it so the caller can retry.

Dual-write direction rule: write **Supabase (the authority / the worker's queue) first**, then the SQLite mirror, and replay mirror updates from Supabase on failure. Exception: forensics/analyze, where SQLite is the immediate source for the inline scan and Supabase is only the worker queue — there the outbox lives in SQLite and replays **to** Supabase. In both cases the mirror is an operational cache, never a source of truth (ADR-0011).

## 1. Inventory

| # | Location | Ops in sequence | SQLite/Supabase mix | Transaction protection today | Partial-failure outcome | Risk |
|---|---|---|---|---|---|---|
| 1 | `src/lib/billing/service.ts:112-255` (`applyTransition`) | 5: Supabase `profiles` UPDATE → Supabase `billing_events` INSERT (ledger) → Supabase `security_audit_log` INSERT → SQLite `profiles` mirror upsert/UPDATE → alert | **Both** | None. Op1 is fatal (returns failure); ops 2–5 individually `try/catch` | Tier applied with no ledger, no audit, stale mirror; op2 failure returns `success:true` + error. Drift is silent | HIGH |
| 2 | `src/lib/db/stores/profile-store.ts:56-70` (`upsertProfile`) | 2: SQLite `profiles` upsert → Supabase `profiles` upsert (swallowed) | **Both** | None | Supabase write missed while SQLite mirror advanced → mirror newer than authority | MED |
| 3 | `src/lib/db/stores/usage-store.ts:106-133` (`incrementScanCount`) | 6: SQLite `usage_logs` ensure+UPDATE, `daily_scan_logs` ensure+UPDATE (no tx) → Supabase RPC `increment_usage_counter` → RPC `increment_daily_scan` | **Both** | None (4 SQLite writes not in `db.transaction()`) | 2nd RPC fails after 1st RPC + all SQLite → route 500s *after* the scan succeeded, month counter incremented but daily not (half-increment) | MED |
| 4 | `src/app/api/forensics/analyze/route.ts:100-162` | 5: SQLite `repositories` insert-or-ignore → SQLite `profiles` upsert → Supabase `repositories` insert (swallowed) → SQLite `scan_jobs` INSERT (PROCESSING) → Supabase `scan_jobs` insert (swallowed) | **Both** | None | Supabase `scan_jobs` insert swallowed → worker (polls Supabase only) **never sees the job**; scan runs inline but never lands in the queue. Plus `INSERT OR IGNORE` race on `repositories` (two concurrent ids) | CRIT |
| 5 | `src/app/api/forensics/delete/route.ts:30-38` | 2 (per action): SQLite `scan_jobs` DELETE → Supabase `scan_jobs` DELETE (swallowed) | **Both** | None | Supabase delete fails → job deleted locally but still claimable in Supabase → deleted job still processed by worker / results re-land | HIGH |
| 6 | `src/app/api/account/delete/route.ts:110-119` | 3: SQLite DELETE `scan_jobs` → DELETE `repositories` → DELETE `profiles` (not in tx; note `cleanupUserData` at line 15 *is* correctly wrapped in `db.transaction()`) | SQLite only | None (raw trio) | Mid-chain failure → orphaned rows / partial local cleanup after Supabase account already deleted | MED |
| 7 | `src/app/api/github-app/webhook/route.ts:193-205` | 2: Supabase UPDATE `scan_jobs`→CANCELLED (`cancelExistingJobs`) → Supabase INSERT new job (`createScanJob`) | Supabase only | None; cancel result never checked, dedup is SELECT-then-INSERT (racy) | Cancel fails on a `synchronize` → old PROCESSING job for the previous SHA survives + new job created → two concurrent scans of one PR, double usage counters | HIGH |
| 8 | `src/lib/csrf.ts:220-223` | 2: SQLite DELETE all tokens → N× INSERT | SQLite only | Closure named `transaction` is **not** a better-sqlite3 transaction | Insert throws mid-loop after the DELETE committed → token table wiped to partial set → all sessions' CSRF tokens invalidated | MED |
| 9 | `packages/worker/core/lib/db.js:267-277` (`deleteRepository`) | 5: DELETE `protected_files` → `repo_packs` → `security_config` → `scan_logs` → `repositories` | SQLite only | None | Mid-chain failure → orphaned child rows referencing a deleted repo | MED |
| 10 | `src/lib/db/stores/calibration-store.ts:47-74` (`ingestScanData`) | 2 logical groups: `runTx` inserts scan_runs, then separate `findingTx` inserts scan_findings — two independent transactions | SQLite only | Partial: each group is a tx, but the groups are not one | `findingTx` fails after `runTx` committed → scan_runs with `findings_total > 0` but zero finding rows → skews `calibrate()` metrics | MED |
| 11 | `src/lib/ground_truth/retention.ts:83-86` (`purgeExpiredRaw`) | 4: DELETE `finding_feedback` → `scan_findings` → `scan_runs` → `pr_outcomes` (correct FK-safe order) | SQLite only | None | Mid-chain failure → feedback purged but findings/runs remain, or runs purged but outcomes remain → inconsistent ground-truth snapshot | MED |

**Healthy reference:** `account/delete/route.ts:15` (`cleanupUserData`) and the worker's job-claim path (`FOR UPDATE SKIP LOCKED` + lease) are the existing patterns to copy.

## 2. Compensation strategy per sequence

Distributed transactions are not available — the primitive per case is a single-db transaction, an idempotency key, or an outbox/replay, chosen per row below.

| # | Remedy (concrete) |
|---|---|
| 1 | **applyTransition** — keep Supabase `profiles` as the single authority. (a) Make the ledger durable and idempotent: `billing_events` insert keyed by a **billing event-id** (webhook event-id / `request_id`) with `INSERT ... ON CONFLICT DO NOTHING`, so PayPal re-delivery (audit §4.4 #1, missing `webhook_events` table) cannot double-apply. (b) Change mirror policy to **Supabase-first + replay**: write authority, then best-effort SQLite mirror; on mirror failure enqueue a reconcile entry and let a cron/job converge the mirror from Supabase (`profiles`/`billing_events`). Never treat op2+ as fully disposable — at minimum the failed ledger surfaces as an alert with a retry. |
| 2 | **upsertProfile** — same mirror policy as #1: Supabase-first (authority), SQLite mirror best-effort, converge via the same reconciliation job. Upsert is already idempotent (`ON CONFLICT`); the gap is only ordering and drift detection. |
| 3 | **incrementScanCount** — split the fix: (a) wrap the 4 SQLite statements (ensures + updates) in a single `db.transaction()`; (b) collapse the two Supabase RPCs into **one** SQL function that increments month and daily counters atomically (`increment_usage(p_user_id, p_month, p_date, delta)`) — atomic on the Supabase side too; (c) catch the RPC failure and **degrade, don't 500** — a failed counter after a successful scan should be an alert, not an error response (audit §4.5 MED). |
| 4 | **analyze** — outbox/replay **from SQLite to Supabase**. The SQLite `scan_jobs` insert is the durable intent (it also feeds the inline scan). Add a `synced_at`/`sync_error` column (or a `pending_sync` table) and have the worker's poll path — or a reconciler — replay the Supabase insert until it succeeds. Never swallow: if the Supabase insert is what the worker consumes, its failure must leave a replayable record. Also fix the `repositories` `INSERT OR IGNORE` race by reading back the winning row id after insert, and wrap the `scan_jobs` insert in try/catch returning "already queued" (audit §4.4 #4 HIGH). |
| 5 | **delete** — reverse the order: **Supabase-first, then SQLite**, and stop swallowing. If the Supabase delete fails, abort and return an error (retryable); deleting locally is only safe after the queue no longer knows the job. If Supabase succeeds but SQLite fails, the local ghost row is harmless (worker reads Supabase). Make the retry idempotent (deleting an already-deleted id is a no-op). |
| 6 | **account/delete trio** — pure SQLite: wrap `DELETE scan_jobs`, `DELETE repositories`, `DELETE profiles` in one `db.transaction()` exactly as `cleanupUserData` (line 15) already does. |
| 7 | **github-app webhook** — idempotency, not a tx. Persist `x-github-delivery` (audit §4.4 #5) as the webhook idempotency key; make cancel-then-create safe by deduping on **(repo, pr_number, status IN PENDING/PROCESSING)** rather than SHA alone, so a `synchronize` whose cancel failed cannot double-scan the PR — either skip the new insert or cancel-and-replace in one Supabase RPC (`cancel_and_create_scan_job(...)`), and propagate cancel failure to the response so GitHub re-delivers (idempotent). |
| 8 | **csrf persist** — replace the plain closure with a real better-sqlite3 `db.transaction()` wrapping DELETE-all + inserts, so a mid-loop failure rolls back instead of leaving a wiped token table. |
| 9 | **worker deleteRepository** — pure SQLite: wrap the 5 deletes in `this.db.transaction()`. |
| 10 | **ingestScanData** — merge `runTx` and `findingTx` into a single `db.transaction()` so a run and its findings commit together. |
| 11 | **purgeExpiredRaw** — pure SQLite: wrap the 4 DELETEs in `db.transaction()` (keep the FK-safe order as the atomic body). |

## 3. Priority ordering (implementation milestone)

1. **#4 analyze outbox/replay (CRIT)** — jobs silently lost in production; worker never sees them.
2. **#7 webhook cancel+create idempotency (HIGH)** — duplicate concurrent scans, double usage counters.
3. **#5 delete Supabase-first (HIGH)** — deleted jobs still claimable/processed.
4. **#1 applyTransition idempotency keys + mirror replay (HIGH)** — tier drift; interacts with the §4.4 CRIT `webhook_events` gap.
5. **#6, #9, #10, #11, #8, and the SQLite half of #3 (MED)** — all pure-SQLite, one-line `db.transaction()` each; batch in one pass.
6. **#3 remaining: single-RPC atomic increment + non-fatal failure (MED)** — Supabase side.
7. **#2 upsertProfile mirror policy (MED)** — low stakes, fold into the reconciliation job from #1.

## 4. What would make these tests catch it

- **Failure injection on the last / non-first op**: in each sequence, mock the 2nd+ write (`supabase.from(...).insert/update` or the SQLite `run`) to throw once. Assert the observable invariant, not just "no crash":
  - analyze: after Supabase insert fails, a replay/outbox record exists and the worker still eventually sees the job.
  - delete: after Supabase delete fails, the local row still exists (or the retry reconciles) — never "deleted locally, claimable remotely".
  - incrementScanCount: when the 2nd RPC fails, the route returns success with a degraded alert — **no 500 after a completed scan** — and month/daily counters stay consistent (month == daily aggregate).
- **Mid-transaction throw tests for pure-SQLite sequences**: inject a throw between statement N and N+1; assert **zero** rows changed (transaction rolled back), not a partial set. Covers worker `deleteRepository`, retention purge, calibration ingest, account/delete trio, csrf persist.
- **Concurrency tests**: fire analyze twice for the same PR concurrently → exactly one `scan_jobs` row per dedup_key (no `INSERT OR IGNORE` duplicate, no 500). Simulate a `synchronize` whose cancel fails → assert at most one active job per PR.
- **Idempotent-redelivery tests**: deliver the same billing webhook / same `x-github-delivery` twice → exactly one applied transition and one ledger row (the event-id key is the assert target).
