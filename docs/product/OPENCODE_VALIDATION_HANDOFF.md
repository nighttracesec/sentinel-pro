# OpenCode validation handoff: collaboration and subscription scans

This handoff describes the implementation currently in this worktree. No tests, builds, typechecks, database migrations, or deployments were run for this implementation. Do not treat the modules as release-ready until the validation below succeeds.

## Worktree

- Path: `C:\Users\sleyt\Documents\Codex\2026-10-15\files-pasted-by-the-user-codex\work\sentinel-cloud-product-closure`
- Branch: `codex/product-closure-cloud`
- HEAD/base: `094b3f2c697941a6cbc617d6dda4d827620f6f18` (`origin/master`)
- Existing presentation, quota, health, scanner-route, and benchmark changes were preserved.

## Main implementation paths

- Entitlements: `src/utils/planFeatures.ts` (hosted scan runs remain 50 / 250 / 2,500 monthly; API requests remain a separate unit; collaboration caps are initial configurable product defaults).
- Group service and billing context: `src/lib/groups/service.ts`, `src/lib/groups/billing-context.ts`, `src/lib/groups/group-name.ts`, `src/lib/groups/rate-limit.ts`.
- Group and invite APIs: `src/app/api/groups/`, `src/app/api/group-invitations/request/`.
- UI: `src/app/dashboard/groups/page.tsx`, `src/app/invite/page.tsx`, `src/components/Dashboard.tsx`, `src/components/LandingPage.tsx`.
- OAuth callback and safe continuation: `src/app/auth/callback/route.ts`, `src/app/api/auth/login/route.ts`.
- Scan billing/reservation integration: `src/app/api/scan/pr/route.ts`, `src/app/api/scan/repository/route.ts`, `src/app/api/scan/repository/[scanId]/route.ts`, `src/app/api/scan/repository/[scanId]/result/route.ts`, `src/lib/scan-quota.ts`, `src/lib/http/scan-quota.ts`, `src/lib/db/stores/scan-quota-store.ts`, `src/lib/scanner/repository_scan_service.ts`.
- Worker/expiry: `src/app/api/cron/expire-quota-reservations/route.ts` and the reservation RPCs.
- Client SDK changes: isolated auxiliary worktree `sentinel-cloud-client-product-closure`, `src/index.ts`, supports optional group/member credentials on hosted repository and remote manifest calls. CLI remote-scan contract is updated in isolated `sentinel-cli-product-closure`; Sentinel Audit now supports the same credentials for its explicit hosted `run --cloud` path. Sentinel Oracle source is available, but it has no hosted scan operation: Oracle PR scans call its local `scanPRFiles` engine; its Cloud account integration is limited to capabilities/usage and Cloud intelligence bearer calls. A linked/stale account snapshot is display-only and does not authorize those local scans.
- Ecosystem integration edits: Audit `adapters/hosted.js`, `workflow/preflight.js`, and `config/tools.json`; Oracle `src/cloud/group-local-scan.ts` and `src/server.ts` add an opt-in group reservation/report lifecycle to the actual PR scan route plus an explicit live-authorization indicator in Cloud status. These worktrees are isolated from their original checkouts.

## Migrations (not applied)

1. `supabase/migrations/20261016000001_groups_and_access_requests.sql`: collaboration groups, owner billing relation, members and permissions, selected repositories, encrypted reusable invitations, verified GitHub identity snapshots, approval requests, activity/reactions, group/member credential hashes, guarded RPCs, and server-only table access. Also tightens profile client writes so callers cannot self-assign plan or GitHub identity fields.
2. `supabase/migrations/20261016000002_subscription_scan_quota_reservations.sql`: hosted scan reservation ledger and RPC changes, payer/actor/group/repository association, idempotency, worker settlement/lease handling, and abandoned reservation expiry. It references the group authorization RPC from migration 1.
3. `supabase/migrations/20261016000003_group_repository_permissions.sql`: per-member/per-repository explicit permission allow-lists, effective permission helper, permission update RPC, and replacement group scan/integration/read resolvers. Effective access is the intersection of the member's group permission and an explicit repository permission; owners are allowed only on repositories they selected for the group.
4. `supabase/migrations/20261016000004_client_reported_local_scan_activity.sql`: adds `settle_client_reported_scan_run`, which revalidates group scan authorization and reservation payer/actor/repository, commits completed Oracle local scans or releases unsuccessful/cache reservations, and writes sanitized `ORACLE` / `CLIENT_REPORTED` activity atomically.

There are four new migrations in the current worktree, not two. Expected order is `00001_groups_and_access_requests` → `00002_subscription_scan_quota_reservations` → `00003_group_repository_permissions` → `00004_client_reported_local_scan_activity`; migration 2 depends on group authorization from migration 1, migration 3 replaces scan/integration/read resolvers with repository-granular checks, and migration 4 depends on the reservation ledger and effective group scan resolver. None has been applied here.

Apply only in a disposable/staging Supabase environment after reviewing schema dependencies and preparing rollback/recovery. No migration has been run here.

## RPC and authorization contracts

Group RPCs include `create_collaboration_group(p_actor,p_name)`, `request_group_access(p_actor,p_token_hash)`, `decide_group_access_request(p_actor,p_request,p_approve)`, `resolve_group_scan_context(p_actor,p_group,p_repository)`, `revoke_group_member(p_actor,p_group,p_member)`, `set_group_member_permissions`, `set_group_member_repository_permissions(p_actor,p_group,p_member,p_repository,p_permissions)`, `group_repository_permission_allowed(p_actor,p_group,p_repository,p_permission)`, `set_group_repositories`, invitation rotation, integration credential create/rotate/revoke, and group scan-read/integration-context resolvers. Service role is the only caller for mutating RPCs; each function rechecks actor, group, permission, resource ownership, subscription, and invitation state as appropriate.

Quota RPCs are `reserve_scan_run`, `commit_scan_run`, `release_scan_run`, and `expire_scan_run_reservations`. Group reservation input includes group and repository; the database re-resolves the payer and active authorization. Personal reservations require actor = payer. Idempotency is scoped to the same actor/group/repository. API-request quota continues to use its separate existing counter.

Billing owner is resolved server-side: personal scans use the effective account owner; group scans use the group's stored billing owner, and the authorization RPC validates active membership, `START_SCANS`, selected repository ownership, active group, and subscription before reservation. A client-supplied payer ID is not trusted.

## HTTP routes

- `GET/POST /api/groups`: list/create.
- `GET/PATCH/DELETE /api/groups/:groupId`: view, rename, archive.
- `GET/PUT /api/groups/:groupId/repositories`: inspect only per-repository-authorized shared resources (owners may inspect owned candidates); update selected repositories.
- `GET/POST/DELETE /api/groups/:groupId/invitation`: retrieve same reusable URL, rotate/create, revoke.
- `GET/POST /api/groups/:groupId/requests`: list pending requests; approve/reject.
- `PATCH/DELETE /api/groups/:groupId/members/:memberId`: update group permissions/revoke.
- `GET/PUT /api/groups/:groupId/members/:memberId/repositories/:repositoryId/permissions`: owner reads/sets explicit repository permission allow-list; empty list removes the grant and denies access.
- `GET/PUT /api/groups/:groupId/activity`: paginated filtered events; set/clear `GREEN`, `AMBER`, `RED` reaction.
- `GET /api/groups/:groupId/activity/:activityId/details`: returns sanitized PR, hosted repository, or remote manifest result summary after group and repository permission checks; source evidence/code is not returned.
- `GET/POST /api/groups/:groupId/credentials`, `DELETE /api/groups/:groupId/credentials/:credentialId`: group key metadata/create/revoke.
- `POST /api/groups/:groupId/member-credential`: member issues/rotates own credential.
- `POST /api/group-invitations/request`: explicit authenticated access request from official invitation URL; `GET` on same route returns only current authenticated user's request status.

The invite landing page validates official origin/path and does not mutate on GET. Supabase GitHub OAuth supplies state/PKCE; callback continuation is allowlisted. The database reads the provider's stable identity ID from `auth.identities`; browser-provided GitHub IDs, logins, and avatars are not accepted as proof. Existing OAuth provider configuration and callback URL must be present in staging.

## Credentials and integrations

Group integration credential (`scgrp_…`) identifies group scope; member credential (`scmem_…`) identifies the actual authenticated member. Both are hash-stored and only returned at creation. Each request rechecks active group credential, member credential, active membership, permission, selected repository, payer, plan and quota. Revocation blocks new calls. No `github_id` client assertion is used.

Cloud repository scans and remote manifest scans accept additive group/member credential headers. The isolated Cloud Client SDK supports `groupCredentials: { groupKey, memberKey, repositoryId }` for hosted archive and manifest calls. CLI `remote-scan` accepts `--group-key`, `--member-key`, and `--repository-id`, or `SENTINEL_GROUP_KEY`, `SENTINEL_MEMBER_KEY`, and `SENTINEL_GROUP_REPOSITORY_ID`; these are credentials, not user-supplied identity claims. The command is explicitly remote; Cloud failure does not claim that a local analysis was performed. Group mode uses Cloud's server-side permissions and shared hosted-run reservation. PR scans, archive scans, remote manifest scans, scan status/results, repository listing, and activity enforce the per-repository permission intersection.

Oracle local group billing endpoints added in Cloud are `POST /api/integrations/local-scans/reservations` (group/member/repository headers, `Idempotency-Key`, JSON `{ repositoryFullName }`; returns a reservation ID and quota counters) and `POST /api/integrations/local-scans/reservations/:reservationId/settle` (same auth headers; accepts only terminal status plus execution/commit/PR/version/duration and severity counts). The first route checks the canonical Cloud repository name and starts the existing monthly ledger reservation. The second calls `settle_client_reported_scan_run`; it never accepts payer or actor IDs from Oracle.

Sentinel Audit's explicit hosted provider (`sentinel-audit run --repo … --commit … --cloud`) now accepts either the existing personal `SENTINEL_CLOUD_API_TOKEN`/session or all of `SENTINEL_GROUP_KEY`, `SENTINEL_MEMBER_KEY`, and `SENTINEL_GROUP_REPOSITORY_ID`. It passes group credentials to the Cloud Client SDK on submission and every status/result poll, and derives an idempotency key from the audit execution ID. Partial group configuration fails preflight/scan; hosted failures remain errors and do not fall back to local scanning. Its local provider remains local and is not represented as `SERVER_VERIFIED`.

Oracle preserves `scanPRFiles` and adds an explicit `SENTINEL_SCAN_MODE=group` mode to the on-demand `POST /api/prs/:number/scan`, the daemon's automatic PR scan, and `src/scan.ts` entrypoint. It requires `SENTINEL_GROUP_KEY`, `SENTINEL_MEMBER_KEY`, `SENTINEL_GROUP_REPOSITORY_ID`, and a Cloud URL (`SENTINEL_CLOUD_URL` or the linked Cloud host). A missing/partial group configuration fails closed; `SENTINEL_SCAN_MODE=local` selects the independent offline path. Before the local engine, Oracle calls `POST /api/integrations/local-scans/reservations` with `Idempotency-Key`, group/member/repository headers and `{ repositoryFullName }`. Cloud checks the canonical repository name against the UUID and returns `{ reservationId, state, reused, used, limit }`. Oracle then calls `POST /api/integrations/local-scans/reservations/:reservationId/settle` with the same headers and `{ status, executionId, commitSha, pullRequest, toolVersion, durationMs, findings }`. Completed local scans commit one shared run; engine failures and newly reserved cache hits release it. An interrupted reservation is released by Cloud expiry. The settlement endpoint re-resolves group credentials, member and repository; the migration RPC rechecks actor/group/repository/payer before changing the ledger.

Oracle sends only execution ID, commit SHA, PR number, tool version, duration and counts for critical/high/medium/low findings. Cloud fixes platform to `ORACLE`, derives actor/group/repository from active credentials, sets provenance to `CLIENT_REPORTED`, stores no scan code or raw findings, and attaches the reservation ID and final quota state. A reservation is admission evidence only; a local result report remains client telemetry and is not independently verified. If result reporting fails after local execution, the on-demand endpoint returns a settlement error with `scanCompletedLocally: true`; the reservation remains pending until a retry or expiry. `/api/cloud/status` returns `authorizationVerified: true` only after live capability validation; cached account/plan fields remain display-only and do not authorize scans.

## Configuration names (no values)

- `GROUP_INVITATION_ENCRYPTION_KEY`: base64-encoded 32-byte AES-256-GCM key. Configure/rotate using the deployment secret manager; never commit it.
- `SENTINEL_CLOUD_URL`, `SENTINEL_CLOUD_API_TOKEN` (personal mode), or `SENTINEL_GROUP_KEY`, `SENTINEL_MEMBER_KEY`, and `SENTINEL_GROUP_REPOSITORY_ID` (Audit group mode).
- Oracle group mode additionally requires `SENTINEL_SCAN_MODE=group`; independent local mode is `SENTINEL_SCAN_MODE=local` or unset with no group credentials. Credentials should be injected through the Oracle process secret manager/environment, never committed to `config.json` or source control. The Cloud URL can come from `SENTINEL_CLOUD_URL`, `cloudApiUrl`, or the linked account's URL; the personal bearer token is not sent on group scan requests.
- Existing Supabase server credentials and GitHub OAuth provider configuration required by the app remain prerequisites; consult the deployment environment names in the existing project configuration rather than copying values into this handoff.
- Existing cron authorization secret remains required for reservation expiry/activity retention routes.

## Suggested validation order

1. Review SQL syntax, grants, RLS, constraints, auth identity availability, and schema dependencies; apply all four migrations only to disposable/staging Supabase and test rollback/recovery.
2. Unit/security tests: group-name Unicode/control/XSS cases; token hashing/encryption; OAuth state and redirect; IDOR; invalid/revoked invitation; duplicate requests; profile self-upgrade; enum reaction constraint; secret redaction.
3. RPC integration tests: group creation caps, repository ownership and selection, request/approval atomicity, member/repository permissions. Verify explicit deny when no permission row exists, group-level ceiling, read-only on repository A while scan is allowed on B, and immediate revocation/tenant isolation/subscription expiration/key revocation.
4. Quota concurrency tests across multiple members and keys; idempotent retries; errors/cancellation/worker lease renewal; stale reservations; UTC period rollover; ensure API request counts are separate.
5. Route/UI tests and client SDK contract tests; test CLI remote group scans (credential flags and environment variables), Audit `run --cloud` group submission plus group-authenticated status/result polling, Oracle PR scans in local and group modes, group reserve-before-engine ordering, idempotent retry, quota commit/release, activity metadata redaction/provenance, and member/key revocation. Confirm cached account state never authorizes Cloud operations.
   For Oracle, also test canonical repository mismatch, partial mode configuration, Cloud outage before reservation, outage during settlement, cache hit releasing a new reservation, and auto-scan/`src/scan.ts` never bypassing group mode.
6. Staging E2E: authenticated GitHub identity, approved collaborator, hosted scan against an admitted shared repository, verified result, activity provenance and exactly one payer quota debit; then status/result reads and revocation rejection.
7. Run project build/typecheck/lint/tests using the repository's package scripts only after the SQL/API integration checks above.

Run `npm test`, `npm run typecheck`, `npm run lint`, and `npm run build` in the Cloud worktree. Run `npm test` and `npm run build` in the CLI, Cloud Client, Oracle, and Audit worktrees as applicable to their package scripts. These commands were not executed during implementation.

## Remaining work / blockers

- Oracle group mode and Cloud's client-reported local-scan contract have been constructed but remain unvalidated until the fourth migration is reviewed/applied in staging and OpenCode validates the scan lifecycle. Relevant changed files are Oracle `src/cloud/group-local-scan.ts`, `src/server.ts`, `src/scan.ts`; Cloud `src/app/api/integrations/local-scans/reservations/route.ts`, `src/app/api/integrations/local-scans/reservations/[reservationId]/settle/route.ts`, and `supabase/migrations/20261016000004_client_reported_local_scan_activity.sql`. The local mode remains independent and has no group attribution or quota.
- Audit group hosted integration has been added but is unvalidated. Its source edits are in the isolated `sentinel-audit-product-closure` worktree.
- Per-repository grants have been implemented in the backend/UI but remain unverified until migration and authorization tests run.
- Worktree snapshots at handoff: Cloud `codex/product-closure-cloud` at `094b3f2c697941a6cbc617d6dda4d827620f6f18` with existing and new uncommitted changes; CLI auxiliary worktree detached at `ae10c223db766a041cb8a3dda561485769b47877` with prior plus new uncommitted changes; Cloud Client auxiliary worktree detached at `924d25d2362545fb58a39189d941f64404614093` with prior plus new uncommitted changes; Oracle `codex/product-closure-oracle` based on `292123e1e2be22781c0184eb444c1b6be9f1840a`, with uncommitted changes; Audit `codex/product-closure-audit` based on `dd5c93a98ef6740bf5216a69aa73a6ca58babcd0`, with uncommitted integration changes. Original checkouts were not edited.
- Validate the new migrations against the actual staging schema and Supabase auth identity shape before applying outside staging.
- Configure the invitation encryption key in deployment secret management before enabling invitation creation.
- No unit, integration, build, security, or E2E result is claimed. Production deployment and commercial limit approval remain separate steps.
