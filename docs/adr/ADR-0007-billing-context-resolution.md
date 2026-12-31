# ADR-0007: Billing Context Resolution

## Status

Accepted

## Context

Sentinel Cloud has multiple entry points for triggering scans:

1. **Manual scans** — triggered by authenticated users via the Dashboard or API. The scan's
   `user_id` is the user's Supabase Auth UUID.

2. **GitHub App webhook scans** — triggered by `pull_request` webhook events. These scans
   have `user_id = 'github-app'` (a literal string, not a UUID) because no authenticated
   user session exists at webhook time.

The worker needs to determine the billing plan (tier) for each scan job to decide whether
to execute it, and to apply plan-specific limits (repo count, collaborators, etc.).

The current architecture uses `profiles.tier` as the single source of truth for billing.
The `app_installations` table has a `billing_user_id` column that links a GitHub App
installation to a Sentinel profile via the installation sender's `github_id`.

### Relevant schema

```sql
-- profiles: single source of truth for billing
profiles (id UUID, github_id BIGINT UNIQUE, tier TEXT)

-- app_installations: links GitHub App installations to billing profiles
app_installations (id BIGINT, account_id BIGINT, billing_user_id UUID REFERENCES profiles(id))
```

### Resolution paths

```
Manual scan:
  scan_jobs.user_id (UUID) → profiles.id → profiles.tier

GitHub App scan:
  scan_jobs.installation_id → app_installations.billing_user_id → profiles.id → profiles.tier
```

## Decision

Extract billing resolution into a dedicated function (`resolveBillingContext`) that:

1. Takes a queue client and a scan job as input.
2. Returns `{ tier: string, billingUserId: string | null }`.
3. Abstracts the resolution path so callers don't know whether the source was a
   direct user lookup or an installation-linked lookup.
4. Treats any job without a resolvable billing context as `FREE`.

The function lives in `packages/worker/billing-context.js` and is the single
module responsible for mapping a scan job to its billing tier.

## Consequences

### Positive

- The worker no longer contains the branching logic inline — it just calls
  `resolveBillingContext(queue, job)`.
- If workspace support is added later (e.g., `scan_jobs.workspace_id → workspaces.tier`),
  the resolution path changes in one place only.
- Tests for billing resolution can be written against a single function.

### Negative

- The function is coupled to the `queue.supabase` client. If the worker's
  database access pattern changes, the function signature may need updating.
- For now, `user_id = 'github-app'` is a magic string that the function must
  know about. If the webhook's `user_id` convention changes, both the webhook
  and this function must change together.

## Alternatives Considered

### A. Inline resolution (current before ADR)
  Kept the branching logic inside `processJob()`. Rejected because it makes
  the worker responsible for business logic that should be abstracted.

### B. Database function / RPC
  A Postgres function that takes a job ID and returns the tier. Rejected because
  it would split the resolution logic between the database and the application,
  making it harder to debug and test.

### C. Workspace model
  A `workspace_id` column on `scan_jobs` that links to a workspaces table with
  a `tier` column. Rejected for MVP because:
  - Current model works for individual users, small teams, and OSS.
  - Workspace becomes relevant only when enterprises need shared billing,
    roles, and multi-admin.
  - No real users yet to validate workspace assumptions.

## Related

- ADR-0005: (implied) profiles.tier as single source of truth
- Migration: `20260704000000_remove_app_installations_tier.sql`
