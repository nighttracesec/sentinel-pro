# Backend Architecture Audit

Systematic layer-by-layer audit of the Sentinel Cloud backend. Each layer gets a
status; the current layer lists findings, severity, and remediation. This
document is the working artifact for the audit — update it as findings are
fixed.

## Layer Status

| Layer | Status |
|---|---|
| 1. Identity | ✅ audited (Hito 2) |
| 2. Billing | ✅ audited (Hito 1/2) |
| 3. Authorization | ✅ audited (Hito 3 / 3.5) |
| 4. Persistence | 🔍 **current** — repositories, data access, transactions, idempotency |
| 5. Observability | ⏳ pending |
| 6. Jobs / Cron | ⏳ pending |
| 7. Security (incl. RLS) | ⏳ pending |
| 8. Performance | ⏳ pending |
| 9. Infrastructure | ⏳ pending |

---

## Layer 4 — Persistence

Audit date: 2026-08-04. Method: table→module mapping, duplicated-SQL scan,
multi-op transaction scan, idempotency review of webhooks/crons/jobs, targeted
verification of top findings.

### 4.1 Repository layer — each table has a single store?

**No.** Only `usage_logs`, `daily_scan_logs`, `scan_cache`, `security_audit_log`,
`csrf_tokens`, `billing_events`, `webhook_events`, `ip_blocks`, and the worker's
own SQLite are single-module. The four business-critical tables are scattered:

| Table | Distinct access files | Stores |
|---|---|---|
| `profiles` | 19 | `profile-store.ts` exists but is bypassed by 18 files |
| `scan_jobs` | 17 | no store |
| `repositories` | 15 | no store |
| `shared_access_logs` | 6 | no store |

23 route files and 7 lib files issue raw `db.prepare()`/`supabase.from()`
directly. The worker's `sentinel.db` (packages/worker/core/lib/db.js) is the
only well-encapsulated SQLite surface.

### 4.2 Duplicated / divergent SQL

Top offenders (all inline, bypassing stores):

1. **Read tier/plan from `profiles` — ~15 copies** with divergent column sets
   (`tier` vs `tier, subscription_start, subscription_end` vs
   `paypal_subscription_id`) and `.single()` vs `.maybeSingle()`. A user's tier
   can be read differently depending on the route. `plan-gate.ts:37`
   (`getUserPlanFromSupabase`) duplicates `profile-store.ts:9`.
2. **Repo ownership lookup — 6 copies + 2 worker.** ⚠️ Divergent casing:
   `repo-ownership.ts:19` uses `LOWER(github_full_name) = LOWER(?)`, while
   `repos/route.ts:57` and `security-contract/route.ts:60` exact-match. A repo
   stored as `Octocat/Hello-World` is owned by one check and not the other.
3. **Scan-job insert — 3 divergent shapes** (webhook: `installation_id`,
   `PENDING`, priority; forensics: `P2`, `PROCESSING`, metadata blob) and status
   updates in 4+ places. Dedup pre-checks also differ.
4. **User-settings read — 4 byte-identical copies**
   (`settings/ai-patterns/route.ts:18`, `scan/pr/route.ts:69,229`,
   `scan/correlate/route.ts:60`).
5. **Profile upsert — 7 variants**, one (`cancel-subscription/route.ts:66`)
   uses `INSERT OR IGNORE` so it silently skips conflicts instead of updating.

Healthy: `usage-store.ts` (no inline `usage_logs`/`daily_scan_logs` queries
exist), `calibration-store.ts` (single source for scan_runs/findings/feedback).

### 4.3 Transaction safety

**There is no `BEGIN`/`COMMIT`/`ROLLBACK` anywhere.** Only `db.transaction()`
(better-sqlite3) at 5 call sites, and none spans a SQLite+Supabase dual write.

- `applyTransition()` (billing/service.ts:112–255): 5 sequential writes, no tx,
  no compensation. Only step 1 (Supabase tier) is fatal; a failure after it
  leaves the tier applied with **no ledger, no audit, stale mirror**. Documented
  as intentional ("never fatal") but the drift is real.
- Dual-write mirror (service.ts:193–229): single statements, best-effort,
  `console.error` only.
- `forensics/analyze` (100–162): SQLite `repositories`/`scan_jobs` insert +
  Supabase insert. Supabase half swallowed → **if it fails, the worker (which
  polls only Supabase) never sees the job** — scan runs inline but never lands
  in the queue.
- `forensics/delete` (30–38): SQLite delete + Supabase delete; Supabase failure
  swallowed → job deleted locally, **still claimable in Supabase**.
- `usage-store.ts:106–133` (`incrementScanCount`): 4 SQLite writes (no tx) + 2
  Supabase RPCs; if the 2nd RPC fails it throws into the route **after the scan
  completed**, turning success into a 500 and half-incrementing the counter.
- `github-app/webhook` (193–205): `cancelExistingJobs` update + `createScanJob`
  insert, errors never checked → cancel failure then job create → duplicate
  PENDING job.
- `csrf.ts:220–223`: the "transaction" is a plain closure, not a SQLite
  transaction.
- `worker/db.js:267–277` `deleteRepository`: 5 sequential deletes, partial on
  mid-chain failure.

### 4.4 Idempotency

> Status: items 1-4 below are resolved as of 2026-08-04 (see 4.6). Left as the
> original findings for the record.
>
> Follow-up hardening (2026-08-04, migration `20260804000001`): the 4 SECURITY
> DEFINER RPCs from `20260804000000` were revoked from PUBLIC/anon/authenticated
> and granted to service_role only; `claim_webhook_event` now reclaims a
> PROCESSING row whose 5-min lease expired; `recover_stuck_webhook_events()`
> sweeps stale PROCESSING rows (wired into the hourly `downgrades` cron); the
> webhook route returns 503 on IN_FLIGHT so PayPal re-delivers. Resolved.

**Riskiest paths:**

1. **CRITICAL — PayPal webhook idempotency depends on a table that does not
   exist in Supabase.** `webhook_events` is defined only in the SQLite schema
   (`local-db.ts:140`); **no Supabase migration creates it** (verified). On
   deployed env the upsert errors → route 500s → PayPal re-delivers →
   double-apply of transitions. Local-only mode additionally skips the table
   entirely. `billing/webhook/route.ts:110–131`.
2. **CRITICAL — cron overlap double-applies DOWNGRADE.**
   `subscription-reconciliation` and `downgrades` both run `0 */4 * * *`, no
   lock, no run-id. Duplicate `billing_events`/`audit_logs`/alerts per user, and
   the same user can be downgraded by both crons in one window.
   `cron/subscription-reconciliation/route.ts:100–103,150`,
   `cron/downgrades/route.ts:33–38,46`.
3. **HIGH — `last_webhook_at` / `last_reconciled_at` are dead columns.** ADR-0011
   specifies them; migrations add them; **no code reads or writes them** (grep
   verified). The reconciliation cron has no "recently reconciled" guard.
4. **HIGH — manual re-scan of the same PR returns 500.** `dedup_key =
   repo#prNumber` (no SHA) hits the SQLite UNIQUE constraint
   (`local-db.ts:101`) and the insert (`forensics/analyze/route.ts:140`) is not
   in a try/catch. Re-scan after a new push hard-fails. Same PR can also be
   enqueued by both webhook (`repo#commitSha`) and manual (`repo#prNumber`) —
   different namespaces → scanned twice.
5. **MEDIUM — GitHub delivery-id unused.** `x-github-delivery` read at
   `github-app/webhook/route.ts:91` but never persisted; dedup is SHA-keyed
   only.
6. **MEDIUM — BASELINE scans have no dedup** (`dedup_key = null`).

**Already solid:** worker job claim is exactly-once per row (`FOR UPDATE SKIP
LOCKED` + 2-min lease + `heartbeat_job` + `recover_stuck_jobs`); GitHub
installation/repo registration upsert-idempotent; scan-cache result dedup;
append-only ledger trigger.

### 4.5 Severity summary

| Sev | Finding | Status |
|---|---|---|
| CRIT | `webhook_events` missing from Supabase migrations → billing double-apply | ✅ fixed |
| CRIT | Cron overlap double-apply (no lock/run-id) | ✅ fixed |
| HIGH | Manual PR re-scan → HTTP 500 (dedup_key no SHA, insert unprotected) | ✅ fixed |
| HIGH | Dead `last_webhook_at`/`last_reconciled_at` (ADR idempotency not implemented) | ✅ fixed |
| HIGH | Ownership query case-sensitivity divergence (6 copies) | ✅ fixed |
| HIGH | No tx/compensation on multi-op writes; Supabase half of dual-write silently swallowed (worker never sees job) | 📐 inventory + strategy |
| MED | `profiles`/`scan_jobs`/`repositories` scattered (no store; divergent shapes) | ⏳ roadmap, deferred |
| MED | `user_settings` 4x identical; `profiles` upsert 7 variants | ⏳ roadmap, deferred |
| MED | `incrementScanCount` second-RPC failure → 500 after success | open |

### 4.6 Remediation roadmap

Status: `✅ done` · `📐 design doc` · `⏳ deferred`.

1. **Billing idempotency (CRIT)** — ✅ done (2026-08-04):
   - Supabase migration `20260804000000_webhook_idempotency_cron_locks.sql`: `webhook_events`
     (event-id PK + `status`), atomic `claim_webhook_event`/`finish_webhook_event` RPCs so a
     delivery is claimed as PROCESSING, completed only after success, and re-processed on FAILED
     (no TOCTOU, no swallowed retries).
   - Webhook writes `last_webhook_at` and finishes the marker on both success and failure.
   - `cron_locks` + `acquire_cron_lock`/`release_cron_lock` RPCs; both
     `subscription-reconciliation` and `downgrades` now acquire a lock and skip overlapping runs;
     reconciliation stamps `last_reconciled_at`.
2. **Forensics re-scan fix (HIGH)** — ✅ done: `dedup_key` keyed by commit SHA (fallback to
   `repo#prNumber` when SHA unavailable), insert wrapped in try/catch returning graceful
   `alreadyQueued`; tests in `src/__tests__/forensics/forensics-dedup.test.ts`.
3. **Ownership query unification (HIGH)** — ✅ done: `repositories-store.ts` (case-insensitive),
   adopted by `resolveOwnedRepo`, `checkReposLimit`, and the `access/*` checks; tests in
   `src/__tests__/db/repositories-store.test.ts`.
4. **Scan-jobs store (HIGH)** — 📐 scoped in `docs/design/persistence-stores-roadmap.md` (Phase 3),
   execution deferred.
5. **Profile store adoption (MED)** — 📐 scoped in `docs/design/persistence-stores-roadmap.md`
   (Phase 2), execution deferred.
6. **Transaction discipline (MED)** — 📐 inventory + strategies in
   `docs/design/transaction-safety-inventory.md`; implementation deferred to the Layer 4 close
   verification.

### 4.7 What to watch in later layers

- Observability: 52 empty/comment-only `catch` blocks in production (billing
  mirror, forensics Supabase sync, account delete, csrf persist, worker rule
  loading).
- Jobs: covered partially here (cron overlap); full retry/backoff review in
  Layer 6.
