# Sentinel Cloud product closure status

**Assessment date:** 2026-10-15  
**Status:** NOT RELEASE READY

This report records the verified state and bounded product-copy corrections made during this pass. It does not claim product closure. Critical requirements for shared scan quotas, secure group membership, member attribution, and verified production configuration remain incomplete or unverified.

## A. Subscriptions

The current application catalog is in `src/utils/planFeatures.ts`. It configures Pro at $39.99/month, Pro Quantum at $79.99/month, and Enterprise at $789.99/month. These values are application configuration only; live PayPal plan details and active product IDs were not verified. The provider implemented in this repository is PayPal; no runtime Stripe integration was found.

| Plan | Configured price | Tracked repositories | Metadata retention | API requests/month | Current collaboration representation |
|---|---:|---:|---:|---:|---|
| Pro | $39.99 | 3 | 30 days | 0 | Up to 1 active repository share |
| Pro Quantum | $79.99 | 10 | 90 days | 5,000 | Up to 10 active repository shares |
| Enterprise | $789.99 | 9,999 | 365 days | 100,000 | Up to 9,999 active repository shares |

`MAX_COLLABORATORS` currently limits repository share links, not verified human members in groups. The public pricing copy now says that a shared monthly scan allowance is not configured and distinguishes API request quotas from scan usage. The actual paid scan counter is effectively 999,999 per user/month, while Free is 10; this is not a reasonable substitute for a commercial subscription allowance.

Usage is stored per user and month. The check and increment are not one atomic subscription-wide reservation, and the current design does not aggregate scans across a billing owner, collaborators, keys, or integrations. Local scans also have no server reservation. These are critical blockers.

The landing page and plan details were corrected to remove unsupported current claims for SSO/SAML, SCIM, managed groups, custom detection rules, contractual SLA, 24/7 support, dedicated security staff, unlimited repositories, and verified collaboration. No price or product identifier was changed.

**Status: BLOCKED** — Live PayPal amounts/product IDs, a canonical subscription-wide scan entitlement, atomic reservation/idempotency, and cross-integration enforcement are not verified or implemented.

### Continuation update — 2026-10-16

- Verified the isolated `codex/product-closure-cloud` worktree at `094b3f2c697941a6cbc617d6dda4d827620f6f18`, based directly on `origin/master`; prior dirty files remain intact.
- Confirmed `reserve_api_call` is an atomic reservation for API request quota only. The hosted remote route currently charges this API allowance on successful HTTP results and releases it on errors, but has no scan idempotency key. This mechanism must not be counted as a monthly scan entitlement.
- Added `src/lib/groups/group-name.ts` and focused tests as a shared Unicode-normalizing validation primitive. No group API or persistence was added in this slice; the primitive is not yet wired into product flows.
- Focused validation: 9 group-name tests passed; ESLint passed on the new files; `git diff --check` passed.
- Full `npm run typecheck` still fails because Next route modules export helper functions/constants in five routes. The scanner import failure is caused by the nested worktree resolving `../sentinel-local` to a nonexistent path, despite the package itself declaring the exports. No build correction or deployment was made in this slice.
- Exact commercial blocker: the catalog defines 5,000/100,000 **API requests**, not monthly scan units; paid scan limits and the billing period semantics for a shared scan allowance are unspecified. Do not infer scan limits from API request counts.

### Continuation delivery — scan quota foundation (2026-10-16)

The owner delegated the initial entitlement values to product judgment. The current proposal is **50 hosted runs/month for Pro, 250 for Pro Quantum, and 2,500 for Enterprise**. A hosted run is one scan operation. It is separate from API request/pulse limits. Local/offline scans do not consume hosted runs. Period rollover uses UTC calendar months.

Implemented in this delivery:

- Added `SCAN_RUNS_PER_MONTH` to the central plan capability matrix and surfaced the distinction in plan copy, `/api/auth/capabilities`, and `/api/auth/usage`.
- Added `scan_quota_reservations` and service-role-only Postgres RPCs for atomic reservation, confirmation, release, and expiry. The reservation is keyed by billing owner, actor, UTC month, and idempotency key; the RPC checks the profile plan and subscription expiry before admission.
- Added a protected cleanup cron every 15 minutes; reservation TTL is two hours.
- Wired synchronous PR scans and remote manifest scans through the reservation wrapper. Successful complete or degraded/partial scan responses commit one run. Request validation errors, rate limits, busy/timeouts, and engine/infrastructure errors release it. Repeating the same active key does not start another scan; repeating a completed key returns a conflict without charging again.
- Wired hosted repository archive submissions to reserve before durable enqueue. Their `202` reservations stay open; the worker's successful completion commits, failed completion/cancellation releases, and lease heartbeats extend the reservation. Expired reservations are excluded from worker claims. The Cloud client now sends `Idempotency-Key` for this API and accepts a caller-supplied stable key for retries.
- Added `Idempotency-Key` on browser PR requests and updated the isolated CLI and cloud-client worktrees to send it for remote manifest scans. The original CLI/client checkouts were left untouched.
- Moved route helpers into sibling modules; full `tsc --noEmit` now passes. Corrected Next's scanner aliases to resolve declared package exports and removed `ignoreBuildErrors`; the Webpack production build completes.
- Added name-validation and scan-entitlement/wrapper tests.

Validation and remaining limits:

- Full typecheck: passed. Webpack production build: passed. ESLint on touched code: 0 errors, 5 existing unused-disable warnings. `git diff --check`: passed.
- Vitest could not be rerun after the final edits under the required Windows runtime guard: Vite attempts a `cmd.exe` child operation that the guard blocks, then its own config loader errors. A local Supabase/Postgres test service was not available, so the migration/RPC concurrency behavior has not been exercised against a database.
- The build still reports the optional `sentinel_x/evidenceFeed.js` `./dependencyIdentity` import as unresolved; it is caught by that module's optional fallback and the file is absent from the verified base commit. This pass did not alter the frozen engine. Next also emits Edge-runtime and middleware-deprecation warnings.
- Group/member aggregation is not yet wired: current scan routes set billing owner equal to the authenticated actor because the group domain does not exist. Therefore this is **not subscription-wide across future group members and not a completed P0 entitlement**. The SQL migration and worker settlement behavior have not been applied or integration-tested. No hosted E2E or production migration/deploy occurred.
- The production Vercel/Render branch could not be verified from the isolated worktree: it has no `.vercel` project link or Render config. No deploy was attempted.

## B. Collaboration

No group, verified GitHub invitation, approval workflow, group-scoped permission model, member revocation, group credential, or group activity domain was found in Cloud migrations or API routes. Existing `shared_access` is password-protected repository sharing; its guest identity and activity fields are client supplied and do not prove GitHub identity.

Several legacy share handlers use SQLite through `getDb()`, which throws on Vercel. The existence of a Supabase shared-access migration does not make these handlers production-safe. Current API token authentication is per individual subject, without group-member attribution.

No GitHub OAuth flow for invite approval, group permission checks, group integration authentication, reactions, or server-paginated group activity has been implemented in this pass.

**Status: BLOCKED** — Core group and identity features are absent; legacy sharing persistence needs a production-supported store and authorization model.

## C. Security

- Existing API token handling hashes tokens and checks expiry/revocation; integration authorization remains individual-account scoped.
- Existing API request reservations/counters must not be treated as commercial scan reservations.
- No group-level RLS or atomic approval/revocation workflow exists.
- Rate limiting has existing shared-store code for selected paths, but full coverage for collaboration operations is not applicable until those endpoints exist.
- No production migrations were applied.
- No secrets or credential values were read or added.

Sentinel CLI scans were run after checking `sentinel --help`. `src/utils/planFeatures.ts` returned no findings. `src/app/sentinel-cloud/page.tsx` returned six heuristic findings on detection descriptions and an example command; `src/components/LandingPage.tsx` returned eleven heuristic findings on same-origin `fetch` calls and descriptive prose. The raw evidence is included in the execution summary; none was validated as a vulnerability. The CLI also reported the host integrity level as `SUSPECT` with low confidence due to a high-precedence PATH entry; this is a host observation, not a Cloud code finding.

**Status: NOT_VERIFIED** — No adversarial API tests, migration/RLS tests, concurrency tests, or authenticated scan E2E run was completed.

## D. Landing

Updated `src/utils/planFeatures.ts` to remove unsupported Enterprise capabilities and distinguish API requests from scan units. Updated pricing cards in `src/components/LandingPage.tsx` to render repository, retention, and API request limits from `getCapabilities()` rather than copying numeric values into the cards. The landing now discloses that live PayPal values are unverified and the shared scan allowance is not configured.

Sentinel CLI, Oracle, and Audit are not represented as group-integrated tools. The cloud-client supports bearer-token hosted scans; CLI's remote-scan path is manifest-only; Audit invokes a local scanner; Oracle's Cloud status can fall back to stale stored account information. None of the inspected contracts currently provides authenticated group-member activity events.

**Status: NOT_VERIFIED** — Focused UI/capability tests, typecheck, and lint ran, but there was no browser render review or complete audit of every public claim.

## E. Benchmark

No benchmark corpus or engine artifact was changed. The benchmark sections of the existing `src/app/sentinel-cloud/page.tsx` were revised to present the preserved OWASP, NPM, and synthetic PR results, define metrics, and state limitations while retaining the surrounding product page. Raw result JSONs were checked against the displayed figures. This exposed an OWASP Cloud FPR mismatch: the raw counts are TP=1,336, FP=1,259, FN=79, TN=66, which yield 95.019% FPR; the old prose said approximately 93%. The derived OWASP report was corrected with the formula, while its historical JSON remains unchanged. NPM counts (529/602 malicious and 28/32 benign false positives) and PR counts (46/60 malicious blocks and 8/40 benign blocks) match their stored results.

No claim of general superiority over CodeQL or broad security guarantees is made by this report. The original evidence remains untouched.

**Status: NOT_VERIFIED** — Displayed metrics were reconciled with stored raw-count artifacts, but the original runners were not rerun and the broader `sentinel-audit` artifact inventory was not independently audited in this pass.

## F. Repositories and release

| Repository | Observed checkout / reference | Local changes before this pass | Changes in this pass | Release status |
|---|---|---|---|---|
| `sentinel-cloud` | User checkout `main` at `ebc469a`, ahead 3 of `origin/main` and diverged from `origin/master`; isolated worktree created from `origin/master` `094b3f2` on `codex/product-closure-cloud` | Many tracked and untracked user files, including research artifacts; preserved | Pricing copy, benchmark page, OWASP derived-metric correction, and this report | No commit, push, migration, or deployment |
| `sentinel-audit` | `main` at `dd5c93a`, clean and tracking remote | None observed | None | Not deployed |
| `sentinel-ecosystem` | `master` at `4f42939`; no remote listed | None observed | None | Not deployed |
| `sentinel-local` | `main` at `cfb24a4`, two tracked files modified | Preserved | None | Not deployed |
| `sentinel-cloud-deploy` | `master` at `8352a90`, tracking `origin/master` | Three tracked source changes and many untracked benchmark/red-team artifacts; preserved | None | Not deployed |
| `sentinel-cli` | `master` at `ae10c22`, one commit ahead of `origin/master` | Preserved | None | Not deployed |
| `sentinel-oracle` | `main` at `292123e`, clean | None observed | None | Not deployed |
| `sentinel-cloud-client` | `main` at `924d25d`, clean | None observed | None | Not deployed |

The checkout's local Vercel metadata contains project identity keys, but current deployment branch and deployed commit were not confirmed. No Render CLI/configuration was available to verify a worker service or deployment. The production reference is therefore not established.

The focused `src/__tests__/frontend/landing-page.test.ts` and `src/__tests__/billing/capability-literals.test.ts` suites passed: 23 tests total. A focused TypeScript project covering the changed UI/capability files passed. The full `npm run typecheck` subsequently failed on Next-generated route types for pre-existing exports in `/api/health`, `/api/intelligence/contribute`, `/api/intelligence/match`, `/api/scan/remote`, and `/api/scan/repository`. Targeted ESLint passed with zero errors and four pre-existing unused-disable warnings in `LandingPage.tsx`; the revised benchmark page linted cleanly. The default Turbopack build stopped because it rejects the external `node_modules` junction used by this worktree. A Webpack build proceeded but failed because `@sentinel/core-scanner/sbom` and `@sentinel/core-scanner/ast_inspector` could not be resolved from the linked dependency tree. The full test suite, adversarial collaboration/quota tests, and hosted-scan E2E were not run. To reuse installed dependencies without installing packages, the worktree has an ignored `node_modules` junction to the existing Cloud checkout. There is no local implementation commit SHA. No PR or production smoke test exists.

## G. Launch gate

| Critical requirement | Status |
|---|---|
| Plans match server-enforced monthly scan capabilities | `BLOCKED` |
| Scan usage is shared and atomically reserved across members and integrations | `BLOCKED` |
| GitHub-verified invitations, approvals, scoped permissions, and revocation | `BLOCKED` |
| Group credentials cannot impersonate members | `BLOCKED` |
| Group audit activity is server-attributed and access-controlled | `BLOCKED` |
| Current live billing prices and product IDs are verified | `NOT_VERIFIED` |
| Public benchmark claims reconciled to stored artifacts | `PASS` |
| Benchmark runners and full artifact inventory independently rerun/reviewed | `NOT_VERIFIED` |
| Deployment branch and deployed commit are verified | `NOT_VERIFIED` |
| Focused UI/capability tests and typecheck | `PASS` |
| Targeted lint | `PASS` (4 existing warnings) |
| Production build | `NOT_VERIFIED` (linked scanner dependency imports unresolved) |
| Full product and adversarial acceptance tests | `NOT_VERIFIED` |

**Release verdict: NOT RELEASE READY.**
