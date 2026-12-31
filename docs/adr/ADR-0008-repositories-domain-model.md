# ADR-0008: Repositories Domain Model

## Status

Accepted (MVP). Expected to evolve.

## Context

Sentinel Cloud started as a user-centric SaaS: users signed up, linked GitHub OAuth,
and manually added repositories to monitor. The `repositories` table reflected this:

```sql
repositories (
  id UUID PRIMARY KEY,
  github_id BIGINT UNIQUE NOT NULL,
  github_full_name TEXT NOT NULL,
  owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  ...
)
```

The GitHub App introduced a second onboarding path: repositories are now registered
via webhook events (`installation.created`, `installation_repositories.added`), not
by individual user action. This creates a tension:

- The **schema** enforces `github_id UNIQUE` — one row per GitHub repository globally.
- The **code** sometimes assumes per-user rows (Dashboard `trackRepo` checked
  `(github_id, owner_id)`).

We need a clear domain model before adding more code.

## Decision

### What a `repositories` row represents

**A `repositories` row represents a GitHub repository that Sentinel knows about.**
It is identified by its `github_id` (globally unique). It exists because some
mechanism — a GitHub App installation or a user action — brought it into the system.

There is exactly one row per GitHub repository. This is enforced by `github_id UNIQUE`
in both Postgres and SQLite.

### What `installation_id` means

`installation_id` records **the GitHub App installation that currently provides
Sentinel access to this repository**. It is:

- **Not** ownership. The repository belongs to a GitHub account (user or org),
  not to Sentinel or any Sentinel user.
- **Not** billing. Billing is resolved through `app_installations.billing_user_id
  → profiles.tier`, independently of `repositories.installation_id`.
- **Not** historical. If the installation is deleted or loses access, the column
  is set to `NULL` (via `ON DELETE SET NULL`).

It is an **operational attribute**: it tells Sentinel which installation token
to use when interacting with this repository. In practice, this matters for
baseline scans (worker updates `baseline_risk` via the installation's token).

For manually-added repos (Dashboard "Add Node" flow), `installation_id` is `NULL`
and `owner_id` identifies the Sentinel user who added it.

### Invariants

Current write paths (`registerRepos()`, `installation_repositories.added`)
maintain the following invariants:

1. **`installation_id` = the installation that currently provides access.**
   `registerRepos()` and the `installation_repositories.added` handler both use
   `upsert({ ... }, { onConflict: 'github_id' })`. When a repo already exists
   (same `github_id`), `installation_id` is updated to the current installation.
   The column always reflects whichever installation last wrote to it.

2. **A repo can have at most one active `installation_id`.**
   When a new installation takes over (`upsert` updates the column), the previous
   installation's ID is overwritten. Multiple installations cannot simultaneously
   claim the same repo under this model. The junction table
   `installation_repositories` is the future solution for many-to-many.

3. **Last writer wins.**
   If the same `github_id` is registered by a different installation, the `upsert`
   silently replaces `installation_id`. There is no merge, no conflict detection,
   and no notification. The MVP assumes only one active installation per repo
   at any given time.

4. **`installation_id = NULL` means "no installation currently provides access."**
   This happens when:
   - The repo was added manually (Dashboard).
   - The installation was deleted (`ON DELETE SET NULL`).
   - The repo has never been linked to an installation.

   Rows with `installation_id = NULL` and `owner_id = NULL` are historical
   records that do not participate in operations until relinked.

5. **`owner_id` is preserved.**
   `upsert` does not include `owner_id` in its payload, so manually-added repos
   retain their `owner_id` after an installation claims the same `github_id`.

### What `owner_id` means now

`owner_id` is **legacy. It identifies the Sentinel user who manually added this
repository through the Dashboard.** It is only populated for repos added before
the GitHub App existed, or for repos added manually by users who want to monitor
repos outside their installations.

It does NOT mean:
- "The repository's GitHub owner" (that is `github_full_name`'s org prefix).
- "The billing responsible" (that is `app_installations.billing_user_id`).

New code should prefer `installation_id` when available. `owner_id` will be
deprecated but not removed, to support non-GitHub-App onboarding paths
(GitLab, Azure DevOps, Bitbucket, manual).

### What happens when an installation is deleted

1. GitHub sends `installation.deleted` webhook.
2. `removeInstallation()` deletes the `app_installations` row.
3. `ON DELETE SET NULL` sets `repositories.installation_id = NULL` for all
   repos that referenced that installation.
4. `ON DELETE CASCADE` on `scan_jobs`? **No, there is no FK from `scan_jobs`
   to `app_installations`.** `installation_id` on `scan_jobs` is just a
   `BIGINT` column without a FK constraint (added by migration
   `20260703000008`). Job rows survive.

   Effect: repos become "unlinked" (`installation_id = NULL`) but their scan
   history remains intact. The Dashboard will still show these repos if they
   are owned by the user (`owner_id = auth.uid()`). GitHub App repos will
   become invisible until a new installation links them.

### Migration plan toward `installation_repositories`

If Sentinel ever needs to support:
- The same repository accessed via multiple installations.
- Collaborative access across organizations.
- Fine-grained "which installation has access to which repo" tracking.

Then the correct model is:

```sql
installation_repositories (
  installation_id BIGINT REFERENCES app_installations(id) ON DELETE CASCADE,
  repository_id UUID REFERENCES repositories(id) ON DELETE CASCADE,
  PRIMARY KEY (installation_id, repository_id)
)
```

When that happens:
1. Create the junction table.
2. Migrate existing data: for each repo with non-NULL `installation_id`,
   insert `(installation_id, id)` into the junction table.
3. Update RLS policies to join through the junction table.
4. Optionally drop `installation_id` from `repositories`.

This migration is straightforward because the junction table is a pure
addition — no existing queries break.

### Future Removal of `installation_id`

`installation_id` on `repositories` is a **denormalized optimization for MVP**.
It will be removed when the `installation_repositories` junction table is
implemented.

Signals that it is time to remove it:
- A second mechanism assigns installations to repos (org-level install, user
  reinstall, collaborator invite).
- RLS policies on `repositories` grow a third `OR` clause in the access check.
- The junction table is created and backfilled.

At that point, drop the column and update all reads to join through
`installation_repositories`. The upsert in `registerRepos()` becomes an
`INSERT` into `installation_repositories` instead.

### RLS encapsulation

Current policies duplicate access logic across tables:

```sql
-- repositories
USING (auth.uid() = owner_id OR installation_id IN (...))

-- scan_jobs
USING (auth.uid() = user_id OR installation_id IN (...) OR repo_hash ∈ (...))
```

Future policies (collaborators, workspace, org roles) will add more OR clauses.
To prevent this, we will create a Postgres function once the pattern stabilizes:

```sql
CREATE FUNCTION can_access_repository(repo_id UUID, user_id UUID)
RETURNS BOOLEAN AS $$
  SELECT EXISTS (
    SELECT 1 FROM repositories r
    WHERE r.id = repo_id
    AND (
      r.owner_id = user_id
      OR r.installation_id IN (
        SELECT id FROM app_installations WHERE billing_user_id = user_id
      )
    )
  );
$$ LANGUAGE SQL STABLE;
```

Policies then become:

```sql
USING (can_access_repository(id, auth.uid()))
```

Deferred until we add a third access path (collaborators, workspace, or org
roles), at which point the duplication cost justifies the function.

## Consequences

### Positive

- **Clear semantics**: each column has one meaning. No more "owner_id means
  billing/ownership/installation".
- **Backward compatible**: existing manual repos continue to work unchanged.
- **Evolution path**: the junction table migration is additive.
- **Dashboard correctly shows both paths**: manual repos + installation repos.
- **`installation_id` is updated on reinstall**: if the webhook path executes,
  `upsert` sets the column to the new installation. Assumes GitHub consistently
  delivers `installation.created` on reinstall.

### Negative

- **`installation_id` is a denormalization**: it creates a 1-repo-to-1-install
  ceiling. Multiple installations accessing the same repo is not supported
  without the junction table.
- **`ON DELETE SET NULL` creates a "zombie" state**: repos with `installation_id
  = NULL AND owner_id = NULL` have no access path. Scan history is preserved,
  but the repo is invisible to the Dashboard until relinked.
- **Dashboard loads repos in two queries + client-side merge**: does not
  scale past a few thousand repos. Acceptable for MVP.

## Assumptions

The MVP model relies on the following assumptions:

- **GitHub delivers consistent webhook events for installations.**
  `installation.created`, `installation.deleted`, and
  `installation_repositories.added/removed` are received in the expected
  order and without gaps. Missed events could leave `installation_id` stale
  or NULL.

- **`github_id` is globally unique.** Two GitHub repositories never share
  the same ID. This is guaranteed by GitHub's platform and enforced by the
  database constraint.

- **One active installation per repository at a time.** The MVP does not
  support multiple installations concurrently accessing the same repo.
  When this is required, the junction table `installation_repositories`
  replaces the denormalized column.

- **All writes to `repositories` for GitHub App repos go through the
  documented webhook flow.** Direct mutations outside `registerRepos()`
  or the `installation_repositories.added` handler could violate invariants.

- **The GitHub App write path always supplies the complete set of columns
  it owns (`github_full_name`, `installation_id`, `visibility`).** Columns
  owned by other workflows (e.g. `owner_id`) are intentionally omitted.
  Omitting them relies on PostgreSQL's `INSERT ... ON CONFLICT DO UPDATE`
  semantics. PostgREST maps the upsert request to that statement, so only
  columns included in the update clause are modified.

## Related

- ADR-0007: Billing Context Resolution
- Migration: `20260704000002_add_installation_id_to_repositories.sql`
- Migration: `20260704000001_fix_rls_for_github_app.sql`
