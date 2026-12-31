# Cloud API Contract

Updated: 2026-09-30

Single source of truth for the **public** Sentinel Cloud HTTP API consumed by
non-browser clients (CLI, Oracle, `sentinel-audit`). It describes what a bearer
caller can rely on; it says nothing about engine internals, which never leave
the Cloud runtime.

Status legend: **SHIPPED** (code + offline tests), **PREPARED** (code/migration
written, not applied/verified against infra), **UNVERIFIED** (needs hosted e2e).

---

## 1. Conventions

- **Unversioned routes.** There is no `/api/v1`. Paths are stable strings
  (`/api/auth/capabilities`, `/api/scan/remote`, `/api/scan/repository`,
  `/api/intelligence/query`). Do not invent version prefixes.
- **Transport:** HTTPS only. `assertSecureBaseUrl` refuses a cleartext endpoint
  before a token can leave the host (plain `http://localhost` loopback is the
  only exception, gated by `isLoopbackHost`).
- **Auth header:** `Authorization: Bearer <token>`.
- **Bodies:** JSON except the repository-scan upload, whose body is the gzip tar
  archive itself (no JSON wrapper).
- **Errors:** JSON `{ error, code? }`. The client maps HTTP status to a stable
  taxonomy (`SentinelCloudErrorCode`), so callers branch on intent, not numbers:
  `UNAUTHORIZED | FORBIDDEN | RATE_LIMITED | QUOTA_EXHAUSTED | UNAVAILABLE |
  INVALID_REQUEST | SERVER_ERROR`.
- **Token hygiene:** a bearer token never appears in an error body, log line or
  thrown message. The client scrubs it from every server/transport string.

---

## 2. Authentication (P0-2b) — SHIPPED (prepared)

Two caller modes, resolved per request by `resolveIntelligenceCaller`:

1. **Session** — a signed-in browser user wins over any bearer token. Identity
   is the session subject id.
2. **Token** — a valid, non-expired `sntl_` API token authorizes token mode,
   carrying the token's least-privilege `scopes`.

A raw token has the shape `sntl_` + base64url(32 random bytes). Only its
**sha256 hex digest** is ever persisted; the raw token is returned exactly once
at creation and never stored.

**Route-facing wrapper:** `resolveIntelligenceCallerSafe` maps failure to:

| Condition | HTTP |
|---|---|
| Missing / invalid / expired / revoked credential | **401** `Invalid or expired API token.` |
| Auth authority unreachable (Supabase down) | **503** `Authentication backend unavailable.` |

A store outage is never a 500 and never an authorization.

### Persistence backend (one backend, selected by environment)

- **Production (`VERCEL=1`)** → **Supabase** via the service-role client.
  `getDb()` (better-sqlite3) is **never** called; it throws on Vercel.
- **Local / dev / test** → the **SQLite mirror**, so offline suites exercise the
  real SQL.
- The backend is chosen by environment, never probed. A production process that
  cannot reach Supabase **fails closed** — it never silently falls back to
  SQLite. There is no dual source of truth in production.

Policy (hashing, scope normalization, expiry, revocation, last-used) lives in
`src/lib/auth/api-tokens.ts`; the store (`src/lib/auth/api-token-store.ts`) only
moves rows, so both backends provably share one policy.

### Plan / capability gate (fail-closed)

Token-mode access is gated by plan **and** token scope. A FREE/unknown/missing
plan, or a scope that does not cover the endpoint, returns **403**. Access is
never granted when the plan cannot be resolved.

> **Resolved (P0-2 note):** PRO previously had `apiAccess=false` with
> `remote_scan=true`, while `buildCapabilitiesEnvelope` derived `remote_scan`
> from `hasApiAccess` — the effective capability was false and PRO remote scans
> hit a permanent 429 (quota limit 0). Canonical source is now the plan's own
> behavioral flags: `PRO.remote_scan=false` (PRO has no API pulses), and the
> envelope derives `remote_scan = caps.remote_scan && hasApiAccess`. A plan can
> no longer declare remote scans without API access and a nonzero monthly
> allowance; a guard test enforces the invariant
> (`src/__tests__/auth/capabilities.test.ts`).

---

## 3. Capabilities — `GET /api/auth/capabilities` — SHIPPED

Resolves the bearer token's plan (`getEffectivePlan`, Supabase first, local
fallback) and returns the consumer envelope. A missing token is 401; a store
outage is 503.

```jsonc
{
  "user": "string | null",
  "subjectId": "string",
  "plan": "string",
  "planLabel": "string",
  "planActive": "boolean | null",   // true only for an active paid entitlement
  "landingUrl": "string | null",     // origin + /#pricing
  "expiresAt": "string",             // token expiry
  "issuedAt": "string",
  "capabilities": {
    "content_intel_lookup": true,
    "remote_scan": true,
    "oracle_integration": true,
    "offline_sync": true,
    "sbom": true,
    "ai_review": true,
    "contribute": true               // optional; older sessions omit it
  },
  "limits": {
    "apiRequestsPerMonth": 0,        // one full-engine call == one "pulso"
    "pulsesPerMonth": 0,             // commercial alias; fall back to the above
    "maxRepos": 0,
    "retentionDays": 0
  }
}
```

Capability keys (verbatim): `content_intel_lookup`, `remote_scan`,
`oracle_integration`, `offline_sync`, `sbom`, `ai_review` (+ optional
`contribute`). Limit keys: `apiRequestsPerMonth`, `pulsesPerMonth` (optional
alias), `maxRepos`, `retentionDays`.

---

## 4. Usage / quota — `GET /api/auth/usage` — SHIPPED

Returns the subject's monthly usage against the plan allowance. Quota checks in
write paths call `checkApiQuota`; an exhausted quota is **429** with
`code: "PULSOS_EXHAUSTED"` plus `used` / `limit`.

---

## 5. Repository scan — SHIPPED (hosted e2e UNVERIFIED)

An asynchronous, engine-in-Cloud scan of an uploaded repository archive. The API
validates and stores; a worker claims, extracts and scans; the result is a
public envelope. The engine never runs in the API.

### 5.1 Submit — `POST /api/scan/repository`

- **Body:** gzip tar archive (raw bytes). No JSON envelope.
- **Content-Type:** `application/gzip` (family also accepts `application/x-gzip`,
  `application/tar`, `application/x-tar`, `application/octet-stream`).
- **Headers:**
  - `x-sentinel-repo-label` — optional, trimmed, capped at 255 chars.
  - `x-sentinel-commit-sha` — optional, must match `^[0-9a-f]{7,64}$` (lowercased;
    invalid values are dropped server-side, rejected client-side).
- **Limits:** `MAX_ARCHIVE_BYTES = 26_214_400` (25 MiB). Declared
  `Content-Length` over the cap → **413** before the body is read; the body is
  also measured after buffering.
- **Rate limit:** 6 requests / 60 s per `(mode, subjectId)` → **429** +
  `Retry-After`.
- **Quota:** monthly API quota; exhausted → **429** `PULSOS_EXHAUSTED`.
- **Response:** `202 { scanId, status: "PENDING" }`.
- **Storage:** the archive is uploaded to the private `repository-scan-uploads`
  bucket at `<ownerId>/<scanId>.tar.gz`. On a failed row insert the object is
  removed (no orphans). The archive is not retained by default; it is cleared on
  every terminal transition.

Failure modes: **400** empty body, **413** too large, **415** unsupported content
type, **502** upload/enqueue failure.

### 5.2 Status — `GET /api/scan/repository/:scanId`

Owner-scoped. `scanId` must be a UUID (`isSafeScanId`); a malformed id is **404**
(the same answer as a scan that does not exist for this owner, by design).

```jsonc
{
  "scanId": "uuid",
  "status": "PENDING | PROCESSING | COMPLETED | FAILED | CANCELLED",
  "createdAt": "iso",
  "updatedAt": "iso",
  "error": "string?"            // present only when the row carries error_message
}
```

### 5.3 Result — `GET /api/scan/repository/:scanId/result`

Returns the public envelope **only when the scan is COMPLETED**; otherwise
**409** `{ error, status }` where `status` is the current scan status. Not found
→ **404**.

```jsonc
{
  "scanId": "uuid",
  "status": "COMPLETED",
  "result": {
    "scanId": "uuid",
    "status": "COMPLETED",
    "engine": { "revision": "string | null", "hash": "string | null" },
    "executionComplete": true,
    "coverageKnown": true,
    "coverageUnknown": false,        // inverse of coverageKnown
    "filesScanned": 0,               // null when the engine did not report it
    "filesFailed": 0,
    "alertsSeen": 0,
    "alertsEnrichFailed": 0,
    "signals": [ { "detector": "...", "severity": "...", "file": "...", "...": "..." } ]
  }
}
```

- `coverageKnown` is true only when the engine reported parsed-file counters;
  `coverageUnknown` is its inverse, never an independent claim. A null
  `engine.revision/hash` must not be upgraded into a coverage claim.
- Signals carry a **fixed public allow-list** of fields; no field is guaranteed
  present (the projection copies only keys the raw alert carried).

### 5.4 Status model

Exactly `PENDING | PROCESSING | COMPLETED | FAILED | CANCELLED`. `PENDING` is
the server's word; the client accepts `QUEUED` as a courtesy spelling and folds
it to `PENDING`, and **never sends** it. Terminal: `COMPLETED | FAILED |
CANCELLED`.

### 5.5 Cancel — no HTTP route

There is **no** `POST /cancel` endpoint. Cancellation exists only as the RPC
`cancel_repository_scan(scan_id, owner_id)`. The client deliberately does not
invent a route. If a hosted cancel endpoint is added, it becomes part of this
contract (and the client surface) at the same time.

### 5.6 Worker claim protocol (server internal)

`repository_scans` RPCs (service-role only): `claim_repository_scan` (oldest
PENDING, `FOR UPDATE SKIP LOCKED`, 2-minute lease + lease token),
`heartbeat_repository_scan`, `complete_repository_scan` (lease-guarded terminal
write, clears `archive_key`), `cancel_repository_scan`, and
`recover_stuck_repository_scans` (re-queues expired leases, bounded batch). The
lease token prevents a stale/cancelled worker from winning a terminal write.

---

## 6. Client surface — `@sentinel/cloud-client` — SHIPPED (39/39 tests)

Zero-dependency, Apache-2.0. Public exports relevant here:

- `submitRepositoryScan(archive, token, baseUrl, opts?)` → `{ ok, data | error }`
- `getRepositoryScan(scanId, token, baseUrl, opts?)`
- `getRepositoryScanResult(scanId, token, baseUrl, opts?)`
- `waitForRepositoryScan(scanId, token, baseUrl, opts?)` — polls status to a
  terminal state, then fetches the envelope.
- Guards/constants: `isSafeScanId`, `normalizeRepositoryScanStatus`,
  `validateRepositoryScanEnvelope`, `validateRepositoryScanSummary`,
  `REPOSITORY_SCAN_STATUSES`, `REPOSITORY_SCAN_MAX_ARCHIVE_BYTES`
  (`26214400`), `REPOSITORY_SCAN_CONTENT_TYPE` (`application/gzip`).

The client mirrors server guards (UUID scanId, 7–64 hex sha, 25 MiB cap, label
cap) so bad input fails locally before an upload is spent. **It ships no
packer:** turning a source tree into a gzip tar is the caller's job (the sibling
`sentinel-audit` package owns packing).

---

## 7. Public / private boundary

Exposed: capability/quota envelope, remote-scan verdicts, content-intel
lookup/match, contributions, and the repository-scan public envelope above.

**Never exposed:** engine internals — module/rule names, private detectors,
scoring internals, raw AST/source, and any tenant decision/trust state. The
worker projects raw alerts onto an allow-listed `signals` array; anything not on
the allow list is dropped before it reaches `result`.

---

## 8. Persistence & migrations

| Object | Migration | State |
|---|---|---|
| `api_tokens` | `20260930000000_create_api_tokens.sql` | PREPARED, NOT APPLIED |
| `repository_scans` + RPCs | `20260930000001_create_repository_scans.sql` | PREPARED, NOT APPLIED |
| `repository-scan-uploads` bucket | `20260930000002_repository_scan_uploads_bucket.sql` | PREPARED, NOT APPLIED |
| `investigation_sessions` + RPC | `20260930000003_create_investigation_sessions.sql` | PREPARED, NOT APPLIED |

`scan_jobs` is **frozen** by owner decision; `repository_scans` is a new table
that never touches it. Verification SQL:
`scripts/verify-cloud-p0-2-3-4.sql` (behavioral block runs in a rolled-back tx).

---

## 9. Gaps / unverified

- **Hosted e2e UNVERIFIED:** no Supabase credentials / engine locally, so the
  engine output shape is not yet confirmed against the envelope allow-list.
- **Migrations NOT APPLIED** (prepare-only by design until infra access).
- **PRO capability contradiction** (§2) unresolved.
- **No HTTP cancel route** for repository scans (§5.5).
- `PRODUCTION_WORKER_PARITY = UNKNOWN` (no Render credentials locally).
