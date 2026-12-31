# Threat Model — Decision Integrity & Tenant Isolation (TIER 0–4)

Status: **Fixes landed + regression suite green (1754/1754).** This document
records the pre-fix findings (as exploit probes), the security invariants they
were reduced to, the fixes, and the post-fix evidence. It is a living contract:
every invariant below is asserted by a named test file, so a regression cannot
re-introduce the finding silently.

## Scope

The hard batch covers the Sentinel Cloud analysis pipeline's *decision* surfaces:

- Scan history reads/writes (`scan/diff`, `scan/correlate`, `scan/pr`).
- The global ground-truth corpus (`calibration`, `forensics/feedback`).
- Content Intelligence verification chain (`pr_scanner_service`, `content_intel`).

Threat actors: **authenticated tenant** (includes free/attacker-registered),
**GitHub App webhook** (unauthenticated fork-PR), and the **local attacker**
with filesystem access to `~/.sentinel`.

---

## TIER 0 — Data Confidentiality (cross-tenant evidence isolation)

**Vulnerability (P0-A, probe:** `exploit_probe_p0a_scan_diff_crossuser`):**
`scan/diff`, `scan/correlate` and `scan/pr` read `scan_jobs` by
`repo_hash`/`repo_full_name` **without a `user_id` filter**. A public repo can
legitimately be owned by multiple tenants (`resolveOwnedRepo` step 2: any caller
whose GitHub token can read a public repo becomes an owner), so tenant B could
read tenant A's scan evidence (secrets in `metadata`) and — in `scan/diff` — even
**write** into tenant A's job row via `.eq('id', current.id)`.

**Invariant:** Every `scan_jobs` read/write in the three routes is scoped to
`user_id = caller.subjectId` **or** `user_id = 'github-app'` for the *owned* repo
(route passes the canonical ownership gate first). B never sees A's evidence, and
a differential write only ever lands on B's own job. The `github-app` branch is
deliberate: the App's PR evidence for a repo belongs to its owner and must remain
visible for diff/correlation (a naive `.eq('user_id', subjectId)` would break it).

**Fix:** added `src/lib/repo-scan-scope.ts` `fetchOwnedRepoScans()` — two-scope
query, merged, newest-first, capped. All three routes now use it.

**Evidence (post-fix):** `src/__tests__/auth/scan_diff_crossuser_security.test.ts`
(3 tests) + `scan_ownership_security.test.ts` (F6 matrix, 26 tests). Verifies:
B reads only B evidence (diff + correlate), B's write targets `scan-tenant-B-1`
and never A's job, both `user_id` scopes are actually queried, the repo owner
still sees GitHub-App PR evidence, and the full ownership matrix (A/B ×
repo/hash × 401/403/200) holds.

---

## TIER 1 — Decision Integrity (global model cannot be poisoned)

**Vulnerability (P0-B, probe:** `exploit_probe_p0b_calibration_poisoning`):**
`POST /api/calibration` let any authenticated tenant ingest arbitrary
`scan_runs`/`scan_findings`, and `POST /api/forensics/feedback` with
`scan_finding_id` let any tenant relabel any finding. Both mutate **global**
ground truth (no owner column in `scan_runs`/`scan_findings`), so a malicious
tenant could move global per-detector precision and corrupt training/feedback.

**Invariant:** Ingesting the global corpus is admin-only (`isAdmin`); labeling a
specific finding requires repo **ownership** (`findOwnedRepo`) or admin. The
legit loop (owner labels own finding → precision updates) still works.

**Fix:** admin gate at the top of `calibration/route.ts` POST; owner-scope check
in `forensics/feedback/route.ts` for the `scan_finding_id` branch.

**Evidence:** `src/__tests__/auth/calibration_poisoning_security.test.ts` (4
tests): non-admin ingest → 403 + zero rows; non-owner relabel → 403 + no
feedback written; owner labels own finding → precision moves (positive control);
admin labels any finding → precision moves.

---

## TIER 2 — Trusted-by-construction (verification is opt-in, not the default)

**Vulnerability (P0-C, probe:** `exploit_probe_p0c_verified_usable_chain`):**
`pr_scanner_service` minted **`verified: true`** records after a *single*
analysis of registry manifests. Those bytes are attacker-publishable (anyone can
publish a package whose tarball hashes to given SRI), so an attacker could
pollute the Content-Intel table with "verified" verdicts that are then served
cross-tenant by `isContentIntelHit` and counted as globally usable by
`queryContentIntel`.

**Invariant:** The registry-analysis path always mints `verified: false`. A
`verified: true` record is produced only by the corroboration path (≥
`MIN_CORROBORATION` distinct contributors) or an explicit admin/abuse feed. A
single observation is never replayable to other consumers and never globally
usable.

**Fix:** `pr_scanner_service.ts` record minting changed to `verified: false`.
(`recordContentIntel` default remains `true` for the explicit feeds that call
it.)

**Evidence:** `src/__tests__/engine/verified_usable_chain_security.test.ts` (2
tests) + `content_intel.test.ts` mirror test: first analysis → `verified:false`,
one observation; second unrelated consumer re-analyzes (`cached:false`,
fetch+1), never served the attacker verdict, accumulates a second still-
unverified observation; telemetry `stateDistribution.malicious.count === 0`
(nothing served). Plus `intelligence_trust.test.ts`: 10 Sybil contributors
cannot outweigh a record — verification is enforcement, and the registry path no
longer grants it.

---

## TIER 3 — Supply chain of the toolchain (schema drift)

**Finding:** the shipped `~/.sentinel/web.db` predated `scan_runs.verdict`
(added to migrations after first deploy), so `INSERT INTO scan_runs (...)`
without the column threw at runtime; `initSchema` (a no-op path) did not apply
ALTERs.

**Fix:** `local-db.ts` now runs migration ALTERs for the drift (columns
`scan_runs.verdict`, plus the calibration-corpus columns) idempotently under the
existing init guard.

**Evidence:** pre-fix the calibration route threw on a fresh DB; post-fix the
`calibration_poisoning_security.test.ts` suite (in-memory SQLite) exercises the
exact INSERT shapes against the migrated schema, and the 1754-test suite runs
green.

---

## TIER 4 — Runtime enforcement & auditability

**Invariant:** A 403 on unauthorized access is uniform and non-oracling — unknown
and not-owned repos return the identical body, and the route rejects **before**
any `scan_jobs` query (so `getSupabaseAdmin` is never invoked on the denial
path). Asserted by `scan_ownership_security.test.ts` (`expect(mocks.getSupabaseAdmin).not.toHaveBeenCalled()`).

**Invariant:** Post-fix security behavior is pinned by regressions named after
the finding they close, so a reviewer can diff `git log -S "exploit_probe"` and
see the migration from probe → invariant without a silent drift.

---

## Fix map (probe → invariant → file)

| Finding | Probe (deleted) | Regression (kept) | Fix |
|---|---|---|---|
| P0-A cross-tenant scan history | `exploit_probe_p0a_scan_diff_crossuser` | `scan_diff_crossuser_security.test.ts` | `repo-scan-scope.ts` + 3 routes |
| P0-B calibration poisoning | `exploit_probe_p0b_calibration_poisoning` | `calibration_poisoning_security.test.ts` | admin gate + owner scope |
| P0-C verified-by-default | `exploit_probe_p0c_verified_usable_chain` | `verified_usable_chain_security.test.ts` | `verified:false` minting |
| F6 ownership matrix | — (pre-existing) | `scan_ownership_security.test.ts` | (kept) |
| schema drift | — | `calibration_poisoning_security.test.ts` | `local-db.ts` ALTERs |
