# ADR-0011: Canonical Identity, Ownership & Billing Model

## Status

In progress — implemented: Billing Service (`applyTransition`) and Migrations
A/B/C are deployed (hito 1); identity unification is done as a **semantic fix**
(hito 2) — see "Post-implementation finding" below. Remaining: capabilities
flags, billing panel + history, cleanup.
Supersedes the ad-hoc dual-source pattern where `owner_id` semantics were
ambiguous across stores (SQLite vs Supabase) and the plan-name checks scattered
across the worker, gates, and UI.

## Context

The hardening batch (plan-gate allowlist, RLS, subscription reconciliation,
worker input validation) closed the critical security vectors, but the audit
exposed three structural problems that will produce "impossible bugs" as the
product grows:

1. **Two sources of truth for identity/ownership.** `repositories.owner_id`
   holds a **username** in local SQLite and a **UUID** in Supabase. The
   ownership fallback in `repo-ownership.ts` therefore never matches, and
   `resolveOwnedRepo` effectively relies on the GitHub token, not on real
   ownership (ADR-0009-adjacent finding: "Fix 3 is cosmetic"). Three stores
   (SQLite, Supabase, auth `user_metadata`) can disagree on the same fact.

2. **Business knowledge is distributed.** `normalizeTier` exists in
   `plan-gate.ts` and again in `worker/plan-gate.js`; the worker knows literal
   plan names (`PAID_PLANS = ['ENTERPRISE']`); `planFeatures.ts` maps legacy
   plans to caps; the UI and billing routes each decide what "paid" means. Five
   implementations of "what can this plan do".

3. **Billing is procedural, not a service.** Webhook, reconciliation cron,
   downgrades cron, change-plan, subscription/cancel routes, and admin all
   write tiers, audit rows, metadata, and alerts independently. There is no
   history of *why* a tier changed, no `last_reconciliation`/`last_webhook`
   timestamps, and no way for a user or support to see the state of their
   subscription without a ticket.

### Principles that this ADR locks in

- **UUID is the only identity.** `auth.users.id`. Username is presentation.
  `github_id` is a stable external key for GitHub identity, never a primary key.
- **GitHub IDs own GitHub objects.** `github_repository_id` +
  `github_installation_id` are the stable keys for repo ownership. Names
  (`repo_full_name`) can be renamed, transferred, or reparented; IDs cannot.
- **Capabilities, not plan names.** Authorization asks
  `getCapabilities(tierId)` → flags. The worker never contains the string
  `'ENTERPRISE'`.
- **One write path for billing.** Every tier transition goes through the
  Billing Service, which persists `billing_events`, writes the audit row, and
  raises alerts. No other code mutates a tier.

## Post-implementation finding (hito 2 — identity diagnosis & semantic fix)

The identity cutover (rollout steps 6–7 below) was executed diagnosis-first,
and **the schema hypothesis in the Context section was falsified**. Live
inspection of the Supabase project (`qjzonyoaxjrxklbvumdi`) showed
`repositories.owner_id` is already `uuid` (with `github_id` `bigint`), and
`scan_jobs.user_id`, `profiles.github_id`, and
`app_installations.billing_user_id` are already UUID/bigint typed. There is no
`owner_uuid` or `github_repository_id` column. The username/UUID mismatch in
Context did not exist in Supabase — SaaS `repositories.owner_id` was already
the auth UUID, so `resolveOwnedRepo` matched.

**The real defect was semantic.** `getAuthUser()` returned `user.id` (a UUID)
in a variable named `username`, and the SQLite mirror's `owner_id` stores that
same UUID for SaaS users (external PayPal strings only for legacy accounts).
The fix was a rename + type hardening, not a data migration:

- `src/lib/plan-gate.ts` now exports `AuthUser` (discriminated union
  `provider: 'SUPABASE' | 'PAYPAL'` with `subjectId`) and the type guards
  `isSupabaseUser()` / `isLegacyPaypalUser()`.
- `username` was renamed to `subjectId` across `plan-gate.ts`,
  `repo-ownership.ts`, and all API-route callers; the field now has the type of
  the identity it carries.
- The webhook's last inline SQLite `UPDATE` (CANCELLED/SUSPENDED/EXPIRED,
  `tier='FREE'`) was removed; the downgrade now flows through `applyTransition`
  in every mode (Supabase, local-only, and the legacy subscription-only-in-
  SQLite fallback). `applyTransition` is now the **only** tier writer.

**Decision §1 `owner_uuid` / `github_repository_id` are not pursued.** Adding
duplicate columns would recreate the two-source-of-truth problem this ADR
exists to kill; `repositories.owner_id` (UUID) + `repositories.github_id`
(bigint) already provide ownership and a stable external GitHub identity.

**Legacy PayPal = Compatibility Mode.** Legacy accounts (a PayPal `subjectId`
that is not an auth UUID, i.e. `userData.user_id || userData.email`) stay
functional but frozen: no new features, no migration targets, no ownership
authority. Their tier writes still pass through `applyTransition`; they exist
only in the local SQLite mirror.

## Decision

### 1. Canonical data model (target)

```
auth
└── auth.users.id (UUID)                ← the ONLY identity
      │
profiles
      ├── id                  = auth.users.id        (PK, FK)
      ├── github_id           BIGINT UNIQUE          (stable GitHub identity)
      ├── tier                TEXT NOT NULL          ('FREE' | 'ENTERPRISE')
      ├── paypal_subscription_id TEXT
      ├── subscription_status TEXT                   (cached PayPal state)
      ├── subscription_end    TIMESTAMPTZ
      ├── scheduled_tier      TEXT
      ├── last_webhook_at     TIMESTAMPTZ            (last PayPal event received)
      ├── last_reconciled_at  TIMESTAMPTZ            (last reconciliation run)
      └── next_check_at       TIMESTAMPTZ            (suggested next PayPal check)

app_installations
      ├── id                  BIGINT                 (GitHub installation id)
      ├── account_id          BIGINT
      └── billing_user_id     UUID REFERENCES profiles(id)

repositories                      ← ownership by GitHub IDs, never by name
      ├── id                  UUID
      ├── github_repository_id BIGINT UNIQUE
      ├── github_installation_id BIGINT
      ├── owner_uuid          UUID REFERENCES auth.users(id)   (replaces owner_id/username)
      ├── github_full_name    TEXT                              (display only)
      └── visibility          TEXT

scan_jobs
      ├── user_id             UUID          (NULL for github-app jobs)
      ├── github_repository_id BIGINT       (add; replaces reliance on repo_full_name)
      ├── installation_id     BIGINT
      ├── repo_full_name      TEXT          (informational; constrained by CHECK)
      └── ... (unchanged)

billing_events                 ← APPEND-ONLY ledger of every billing transition
      ├── id                  UUID      (typed columns first; JSONB only for
      ├── user_id             UUID REFERENCES auth.users(id)  genuinely unknown data)
      ├── event               TEXT   ('SUB_CREATED','SUB_ACTIVATED','RENEWAL',
      │                              'UPGRADE','DOWNGRADE','RECONCILIATION',
      │                              'WEBHOOK','SYNC_NOW','ADMIN_ADJUSTMENT')
      ├── event_version       INT    NOT NULL DEFAULT 1   (shape/meaning version)
      ├── from_tier           TEXT
      ├── to_tier             TEXT
      ├── origin              TEXT   ('webhook'|'cron'|'admin'|'manual'|'system')
      ├── reason              TEXT   (human motivation: admin override, sweep…)
      ├── actor_user_id       UUID   (nullable; admin/self)
      ├── actor_ip            TEXT   (nullable)
      ├── paypal_subscription_id TEXT
      ├── paypal_status       TEXT   (external PayPal state captured AT EVENT TIME)
      ├── paypal_response_id  TEXT   (correlation: PayPal transaction/event id)
      ├── webhook_id          TEXT   (correlation: webhook delivery id)
      ├── request_id          TEXT   (correlation: request/cron run id)
      ├── trace_id            TEXT   (correlation: one logical operation, end-to-end)
      ├── metadata            JSONB  (ONLY genuinely unknown data — see discipline rule)
      └── created_at          TIMESTAMPTZ DEFAULT NOW()

security_events                ← append-only security timeline, same discipline
      ├── id                  UUID
      ├── user_id             UUID REFERENCES auth.users(id)
      ├── event               TEXT   ('LOGIN','PASSWORD_CHANGE','API_KEY_CREATED',
      │                              'API_KEY_REVOKED','GITHUB_INSTALL',
      │                              'TOKEN_ROTATION','ADMIN_OVERRIDE',
      │                              'RLS_DENY','SCAN_BLOCKED')
      ├── event_version       INT    NOT NULL DEFAULT 1
      ├── origin              TEXT   ('webhook'|'cron'|'admin'|'manual'|'system'|'auth'|'api')
      ├── reason              TEXT
      ├── actor_user_id       UUID   (nullable)
      ├── actor_ip            TEXT   (nullable)
      ├── request_id          TEXT
      ├── trace_id            TEXT
      ├── metadata            JSONB  (discipline rule applies)
      └── created_at          TIMESTAMPTZ DEFAULT NOW()
```

Key rule: **`github_full_name` is never used in a WHERE clause that grants or
denies a scan.** Ownership checks use `github_repository_id`/`owner_uuid` in
Supabase, and the SQLite mirror stores the same UUIDs.

### 2. Capabilities as the only authorization language

`src/utils/planFeatures.ts` becomes the single canonical module. `PlanId` is
still `'ENTERPRISE'`, but a new `PlanCapabilities` surface adds **behavioral
flags** next to the existing quotas:

```ts
interface PlanCapabilities {
  // existing quotas ...
  // new behavioral flags (authz reads these, never plan names):
  prScanning: boolean;          // can scan PRs (paid feature)
  baselineScanning: boolean;    // always true (free feature)
  githubAppAutoScan: boolean;   // webhook-driven scans on PR events
  apiAccess: boolean;
}
```

- `worker/plan-gate.js` is replaced by a thin wrapper that imports the
  capabilities module: `isScanEnabled(tier, type)` → `type === 'BASELINE' ?
  caps.baselineScanning : caps.prScanning`. The literal `'ENTERPRISE'`
  allowlist is deleted.
- `src/lib/plan-gate.ts` (`checkPlanGate`) reads `caps` for the "any paid
  plan" decision instead of maintaining a parallel index/hierarchy.
- `getCapabilities()` normalizes legacy rows (`PRO`, `PRO_QUANTUM`, `QUANTUM`)
  once, in one place; no other module re-derives tier aliases.

### 3. Billing Service (implemented — `src/lib/billing/service.ts`)

Exposes exactly three public read contracts plus one internal transition:

```
getTier(userId)            → string          (normalized profiles.tier)
getCapabilities(tierId)    → PlanCapabilities
isSubscriptionActive(sub)  → boolean         (PayPal KEEP_STATUSES + cached state)
```

And the single write path — private, never exported for use outside the service:

```
applyTransition(input, supabase?)
  input: { userId, event, origin, fromTier, toTier, reason, actorUserId,
           actorIp, paypalSubscriptionId, paypalStatus, paypalResponseId,
           webhookId, requestId, traceId, metadata, profile mutations… }
  1. writes profiles row update (single UPDATE)
  2. inserts billing_events row (event_version=1, reason, trace_id, correlation)
  3. writes audit_logs (action, actor, IP, origin)
  4. mirrors to local SQLite (best-effort; upsert for webhook ACTIVATED)
  5. fires alert policy (e.g., cancellation, ledger write failure)
```

- `supabase` is injected for testability; `null` = local-only mode (mirror +
  alerts run, Supabase writes skipped). `undefined` = fall back to admin client.
- A failing ledger insert is **non-fatal**: the tier change is already applied
  and the gap is surfaced as an error alert. A failing profile update IS fatal
  (returns `success:false`) so PayPal/retry semantics hold.
- `request_id` and `trace_id` are first-class correlation fields: every write of
  one logical operation (webhook → billing → security → audit) shares them so
  an incident reconstructs in seconds.

**Composition rule — the service coordinates, it does not implement.** Billing
Service is a thin orchestrator over four single-purpose collaborators, so it
cannot become a God Object:

```
BillingService (orchestrates)
      ├──→ TierRepository     (reads/writes profiles.tier + cached PayPal state)
      ├──→ AuditService       (writes audit_logs + security_events)
      ├──→ AlertService       (sendAlert policy: flapping, failure, divergence)
      └──→ MirrorService      (best-effort local SQLite mirror)
```

The collaborators are the existing `@/lib/admin`, `@/lib/audit`,
`@/lib/notifier`, `@/lib/local-db` modules — the service only orchestrates them.

Any new write path must go through `applyTransition`; nobody outside the
service mutates a tier. Callers only ever call the three read contracts.
All seven former write sites now route through `applyTransition`:
`webhook`, `cron/subscription-reconciliation`, `cron/downgrades`,
`billing/subscription`, `billing/change-plan`, `billing/cancel-subscription`,
`admin/users`. Direct `.update({ tier })` calls are removed from all of them.

**Metadata discipline rule.** `billing_events.metadata` / `security_events.metadata`
hold ONLY genuinely unknown data (free-form request payloads, ad-hoc flags).
Permanent attributes get typed columns — that is why `paypal_status`,
`paypal_response_id`, `webhook_id`, `request_id`, `trace_id`, `reason`,
`event_version` exist. A reviewer rejects a PR that stuffs a repeatable attribute
into `metadata` instead of a column.

**Plan identity.** `profiles.tier` (and the `tier` CHECK) stays frozen as a
migration-safe snapshot during the identity/cutover phases. The clean `plans`
table (`id`, `slug`, `display_name`) with `profiles.plan_id` FK lands in the
capabilities-consolidation phase (#2), not now — adding it today would open a
second front before the double source of truth is dead.

### 4. `billing_events` is an append-only ledger

Enables support to answer "why is this user FREE?" in one query. RLS:
`authenticated` may SELECT own rows; `service_role` everything; INSERT
service-role only (client never writes history).

Enforced in the database, not just in code: Migration C installs an
`enforce_ledger_append_only()` trigger function on `billing_events` and
`security_events` that raises on any `UPDATE` or `DELETE` **for every role**
(including `service_role` — RLS alone is insufficient because `service_role`
bypasses it). Corrections are therefore new rows, never in-place edits. Each row
carries `event_version` (shape/meaning of the row), `reason` (human motivation),
and `trace_id` (one logical operation, correlated across billing/security/audit)
so a reconstruction query returns the exact causal chain.

### 5. User-facing billing surface (built on the service)

- **Billing panel** in the dashboard: plan, status, renewal date, method,
  PayPal subscription id, next charge, last webhook received,
  last reconciliation, origin badge (`✔ ACTIVE — Webhook + Recon` /
  `⚠ Degraded — Subscription expired`).
- **"Sincronizar ahora"** button → `POST /api/billing/sync` (authenticated):
  live PayPal check via the service, `applyTransition` if changed, audit
  `origin='manual'`, returns updated state. No wait for the cron. **Rate-limited
  to 1 call per 10 minutes per user** — each click hits the PayPal API, so the
  button is a diagnostic tool, not a loop target.
- **Audit fields** on every plan change: actor (who), IP, origin
  (webhook/cron/admin/manual).
- **Visible history timeline** rendered from `billing_events` (and
  `security_events`): rows like `8 Jul · Upgrade FREE→ENTERPRISE · Webhook ✓`,
  `8 Ago · Renewal · ACTIVE`, `14 Ago · Manual Sync · No changes`. This is a
  support tool that answers "why am I FREE?" before a ticket exists.
- **Flapping alert**: if a user transitions tier more than N times in a window
  (e.g., 3 in 10 min), `sendAlert` fires.

### 6. Internal ops tooling (owner-only, day 2 of this ADR)

- **Billing health dashboard** (admin): per ENTERPRISE user — tier, last
  reconciliation, last webhook, PayPal state, SQLite state, Supabase state.
  Detect divergence in minutes.
- **Daily health check** (new cron `/api/cron/health`): pings Supabase, PayPal
  token endpoint, worker `/health`, GitHub API, and last cron run timestamps;
  alerts on any red.

### 7. Rollout order (design → data → code, no behavior change at each step)

1. **This ADR is the contract.** All subsequent changes must conform.
2. ✅ **Migration A** (deployed): `20260803000005_canonical_billing_schema.sql`
   — profiles observability columns + `billing_events`. No reads changed.
3. ✅ **Migration B** (deployed): `20260803000006_billing_correlation_security_events.sql`
   — correlation columns + `security_events`.
4. ✅ **Migration C** (deployed): `20260803000007_ledger_immutability.sql` —
   `event_version`/`trace_id`/`reason` on both ledgers + append-only trigger
   function. Validated with `BEGIN/ROLLBACK` before push.
5. ✅ **Billing Service** (deployed in code): `applyTransition` is the only tier
   write path; all six former write sites route through it; ledger failure is
   non-fatal (alerts), profile failure is fatal.
6. ✅ **Not needed — see Post-implementation finding.** The username→UUID
   backfill was skipped: Supabase `repositories.owner_id` is already `uuid`, and
   the SQLite mirror already stores UUIDs for SaaS users.
7. ✅ **Code cutover (identity) — done as a semantic fix (hito 2).**
   `getAuthUser()` returns the typed `AuthUser` (`subjectId`, provider
   discrimination); the `username` → `subjectId` rename is complete across
   gates and routes; the webhook's inline SQLite tier UPDATE was routed through
   `applyTransition`. The UI/gates capabilities reads land with step #2; old
   paths stay until tests prove the new path.
8. **Cleanup migration:** drop username-based columns/indices, drop
   `user_metadata.tier` writes, drop the worker allowlist literal.

## Architectural Rule

**Single Business Entry Point Principle (SBEP).** Every business concept —
mutation, authorization, resolution, or definition — has exactly one public
entry point. That entry point coordinates specialized collaborators; it never
concentrates the whole domain's logic.

```
Tier          → applyTransition()    (the only tier writer in the codebase)
Ownership     → resolveOwnedRepo()   (the only ownership resolution entry point)
Authorization → checkCapability()    (the only allow/deny entry point for routes)
Configuration → getCapabilities()    (the only capability/limit definition)
```

Rules derived from this principle, stated explicitly:

1. **One writer per state.** A tier exists in `profiles`; only `applyTransition`
   mutates it. No route, cron, or admin path ever calls
   `profiles.update({ tier })` directly (the webhook's inline SQLite writes are
   gone).
2. **The mirror never decides.** SQLite accelerates reads; it never grants or
   denies a permission, never decides billing, never decides ownership. The
   authority is always Supabase (`profiles` / `repositories`) or the GitHub
   token enforced by GitHub's own scopes.
3. **New entry points adopt the same shape.** New business state that needs a
   mutation gets its own single entry point with audit/correlation fields and
   the same `{ success, error? }` contract — not a widening of an existing one.
4. **Size guardrail.** `applyTransition()` and every future entry point stays
   under ~250 lines. Growth past that means extracting collaborators, never
   adding steps inline.
5. **Authorization and configuration are two layers, not one.** Capabilities
   are exposed through two APIs with two distinct responsibilities:
   - `checkCapability(subjectId, requiredCapability)` is the **only public
     authorization entry point**. Routes and components never read capabilities
     to allow or deny — they call this. Audit, metrics, feature-flag, tracing
     and AB-test hooks live here, in a single layer.
   - `getCapabilities()` is the canonical capability/limit **definition**.
     Services may read it for operational limits, quotas or feature metadata
     (`RETENTION_DAYS`, `MAX_REPOS`, `MAX_SHARE_DURATION_MS`). That is
     configuration, not authorization — but it is never used to make allow/deny
      decisions. `capability-literals.test.ts` already bans `checkPlanGate` and
      plan-name comparisons in routes; the next hardening step extends it to ban
      routes from reading authorization flags (`prScanning`, `apiAccess`, ...)
      directly — no route does that today, and the test will keep it that way.
6. **`checkCapability()` answers one question only: "May subject X perform
   capability Y?"** Being the only authorization entry point makes it a magnet
   for business rules, so what does NOT belong here is stated explicitly:
   - Billing transitions → Billing service (`applyTransition()`)
   - Repository ownership → `resolveOwnedRepo()`
   - GitHub installation state → GitHub policy provider
   - License validation → License resolver
   - Organization membership → Organization policy
   - Feature rollout logic → Feature flag provider

   `checkCapability()` orchestrates those collaborators; it does not replace
   them. It shares rule 4's size guardrail (~250 lines): growth past that means
   extracting collaborators, never adding rules inline.

## SBEP as a Review Criterion

SBEP is the review filter for any PR that introduces a new business concept:

- [ ] Does this PR introduce a new business concept?
- [ ] If yes: does it have exactly one public business entry point?
- [ ] Does this PR introduce a **second** public entry point for an existing
      business concept (`forceTransition()`, `updateTierDirectly()`,
      `grantCapability()`, ...)?
- [ ] If an entry point already exists, why is it insufficient?
- [ ] Is that entry point orchestrating specialized collaborators instead of
      implementing domain logic inline?
- [ ] Does the new entry point depend only on specialized collaborators, instead
      of reimplementing their logic?
- [ ] Does it preserve the SBEP principle?

## Consequences

### Positive

- **One fact, one store.** Ownership, tier, and history converge; the
  SQLite/Supabase/metadata tri-state disagreement disappears.
- **Authorization is auditable in one place.** A reviewer reads capabilities +
  the Billing Service, not five implementations.
- **Support becomes self-service.** `billing_events` + the billing panel
  answer the "why am I degraded?" ticket before it is opened.
- **Resilience to PayPal outages.** `last_webhook_at`/`last_reconciled_at`
  make the system diagnosable and give `sync` a defined behavior.
- **Ownership survives GitHub renames/transfers.** Names stop being
  authorization inputs.

### Negative

- **Larger initial refactor** than a bare `username → UUID` migration; the
  dual-write mirror (SQLite) must be updated in lockstep or the mirror is
  dropped for ownership reads.
- **Billing Service is new surface** that must not become a god-module; it
  exposes three read contracts and one internal transition, nothing else.
- **billing_events / security_events** grow unbounded → need the same retention
  discipline as ADR-0010 (export/purge or monthly rollup). `RLS_DENY` in
  particular is high-volume; if it is ever recorded, it must be sampled or
  TTL'd so the timeline stays useful.

## Alternatives Considered

### A. Bare username → UUID migration (original roadmap)
  Rejected as the *first* step: fixes the mismatch but leaves names as the
  ownership key, so GitHub renames/transfers still break attribution, and the
  capabilities/plan-name duplication is untouched.

### B. GitHub IDs only, drop repositories ownership entirely
  Ownership == "app installed + token can read". Rejected: loses multi-repo
  attribution and admin controls; a stolen broad token would grant everything.

### C. Keep user_metadata as a billing cache
  Rejected: it is a third source of truth with no audit trail; the service
  writes tier only to `profiles` + `billing_events`.

## Assumptions

- `profiles.tier` remains the single source of truth for tier (ADR-0007).
- The local SQLite mirror remains the operational cache for scan metadata and
  offline contracts, but is **never** the authority for ownership or tier.
- No external API break: the existing REST responses (plan, scan results) stay
  identical; only internal reads move.
- `repo_full_name` stays constrained by the CHECK added in the hardening batch.

## Related

- ADR-0007 — billing context resolution (profiles.tier is the source of truth)
- ADR-0010 — four domains, one direction (retention discipline for
  `billing_events`)
- Hardening batch: `worker/plan-gate.js`, `src/lib/plan-gate.ts`,
  `src/lib/repo-ownership.ts`, `subscription-reconciliation/route.ts`,
  `20260803000004_scan_jobs_enqueue_hardening.sql`
- Migration A (deployed): `20260803000005_canonical_billing_schema.sql`
  (profiles observability columns + `billing_events`)
- Migration B (deployed): `20260803000006_billing_correlation_security_events.sql`
  (correlation columns + `security_events`)
- Migration C (deployed): `20260803000007_ledger_immutability.sql` (append-only
  enforcement + `event_version`/`trace_id`/`reason`)
- Billing Service (implemented): `src/lib/billing/service.ts` + tests
  `src/__tests__/billing/billing-service.test.ts`
- `src/utils/planFeatures.ts` — the single capabilities module this ADR extends
