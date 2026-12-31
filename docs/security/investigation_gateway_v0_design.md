# Design — Sentinel Investigation API v0

Status: **Design phase — no code.** Companion to
`investigation_gateway_threat_model.md` (threats),
`investigation_api_operations.md` (exact operation contracts) and
`investigation_gateway_invariant_tests.md` (acceptance contract).

This document specifies the V0 implementation surface. Scope is intentionally
small: the operator's local agent gets a closed, read-only, semantic interface
to **two families of information** — administrative analytics (`admin.*`,
aggregated) and community security intelligence (`security.*`, declassified).
It inherits all Sentinel-wide security controls by direct import — never by copy.

## Goal

> **"Give the agent a closed query interface for two types of information the
> operator needs."** Not a general SQL/Sentinel gateway.

**Non-goals (V0):**
- No mutations: no writes, no re-scans, no retries, no merges, no billing.
- No evidence download (no object storage exists); no publish path.
- No raw SQL, no table/column selection, no schema discovery.
- No shell, no deployment, no `git push`, no `fetch`/`url` tools.
- No network-facing listener.

## Architecture

```
                    OPERATOR
                       │
                       │  short-lived local token (identity only)
                 OpenCode / IA
                       │
                 HTTPS outbound (localhost / IPC)
                       │
              ┌────────▼─────────────┐
              │  Investigation API   │
              │  capability allowlist │
              │  entitlement / isAdmin│
              │  classification proj  │
              └────────┬─────────────┘
              ┌────────┴────────┐
              │  ADMIN ANALYTICS │  SECURITY INTEL
              └────────┬────────┘
                       │
                 semantic query layer
              (computeMatch / queryContentIntel /
               computeDependencyIntelligence / …)
                       │
                 ownership / scope
                       │
              Supabase service_role (never crosses)
                       │
                    audit_logs
```

- The agent opens the connection outbound; the API is a **client** of Supabase
  with `service_role`, used only behind capability + entitlement + classification
  gates.
- Credentials live only on the operator's machine, are short-lived and
  rotatable, and are never echoed to the agent or the IA.

## Request pipeline

Every request flows through the same gates, in order, before any Supabase call:

1. **Authenticate** the principal (local token; nonce in V1+).
2. **Capability check** — is the requested op in the principal's capability set?
3. **Admin gate** — `admin.*` additionally requires `isAdmin` (`src/lib/admin.ts:31`).
4. **Entitlement check** — `plan-gate`/`intelligence-auth` fail-closed, same
   policy as the production API surface.
5. **Classification projection** — determine the op's max data tier
   (INTERNAL / COMMUNITY / SENSITIVE-metadata).
6. **Semantic query** — map the op to a closed existing function; no SQL input.
7. **Ownership/scope** — no V0 op is scan-scoped; when a scan-scoped op is
   added (V1+), it resolves via `repo-ownership.ts` / `repo-scan-scope.ts`
   (single authority, INV-12).
8. **Field-allowlisted response** — zod-validated; response field set ==
   contract set (INV-08/INV-14).
9. **Audit event** — every request writes a chain entry via `createAuditLog`.

Denial at any step returns the TIER 4 uniform non-oracling 403 **before** any
`service_role`/Supabase invocation.

## Principal & capabilities (V0)

The agent is **not** a Sentinel user. It is a typed principal bound to the
operator's real Sentinel identity:

```
LOCAL_INVESTIGATOR
      ↓
operator subject (owner)
      ↓
isAdmin / plan entitlement of the OPERATOR
```

`isAdmin(...)` (`src/lib/admin.ts:31`) and `getEffectivePlan(...)`
(`src/lib/plan-gate.ts`) are evaluated for the **operator**, never for a
synthesized "magic user" — the gateway fails closed if the operator identity is
not resolvable. Capability set is static; there is no grant/issue path, so
capability escalation is not reachable.

| Capability | Max tier | Gate |
|---|---|---|
| `admin.get_customer_metrics` | INTERNAL | operator + `isAdmin` + entitlement |
| `admin.get_customer_trends` | INTERNAL | operator + `isAdmin` + entitlement |
| `security.list_incidents` | COMMUNITY | operator + entitlement |
| `security.get_incident` | SENSITIVE (metadata) | operator + entitlement |
| `security.reputation_lookup` | COMMUNITY | operator + entitlement |

## Semantic surface (INV-13, INV-01, INV-02)

The agent never names tables/columns/SQL. Each op maps to a closed existing
function. Full contracts (inputs, outputs, per-field classification, blast
radius) live in `investigation_api_operations.md`:

- `admin.get_customer_metrics` → SQL aggregation over `profiles` + `billing_events`
  (template `src/app/api/admin/stats/route.ts:22-52`)
- `admin.get_customer_trends` → SQL buckets over `profiles.created_at` +
  `billing_events` (`DOWNGRADE` split by `to_tier`)
- `security.list_incidents` → `computeDependencyIntelligence`
  (`content_intel_dashboard.ts:250`) + `getObservationsByPackage`
  (`content_intel_evidence.ts:581`)
- `security.get_incident` → `getObservationsByPackage` (`content_intel_evidence.ts:581`),
  keyed by the canonical `incidentId` from `list_incidents`
- `security.reputation_lookup` → `getCachedPackageReputation` (`reputation_cache.ts:62`)

Deferred out of V0 (each is a separate surface to validate/classify/audit/
rate-limit/test/fuzz and none is required by the business case): `security.match`,
`security.ioc_lookup`, `security.exploit_path`.

No op accepts SQL, a table name, or a schema literal. Contracts are validated
against a snapshot asserting no such literals exist (INV-02 test).

## Layering (no handler touches the database)

```
Handler
  ↓
Operation            (validates input, resolves the op)
  ↓
Semantic service     (existing function; the only DB touchpoint)
  ↓
Projection           (classification + field allowlist + redaction)
  ↓
Audit                (createAuditLog, chain)
```

No domain (admin/security) touches Supabase directly from a handler; the agent
never controls the query.

## Data classification (INV-14)

| Tier | Agent access |
|---|---|
| PUBLIC / COMMUNITY | read |
| INTERNAL | read (operator) |
| SENSITIVE | read as **metadata only** (hashes, signals) |
| SECRET | never |

Classification is enforced per field at projection time: the response schema for
an op declares its max tier, and the projection drops any field above it.

## Ownership authority (INV-12)

The API imports `repo-ownership.ts` / `repo-scan-scope.ts` — the same functions
used by the production routes. There is **no copied ownership logic**. V0 has no
scan-scoped op, so the gate is exercised when a scan-scoped op is introduced
(V1+); the parity suite runs the ownership matrix against the production routes
and must match exactly before any such op ships.

## Entitlement (INV-11)

The API calls the same entitlement functions as the API surface
(`plan-gate.checkCapability` / `checkPlanGate` / `isEntitlementExpired` and
`intelligence-auth.assert*Capability`). Expired/corrupt entitlement → fail-closed
denial, matching the existing suite.

## Response contracts, redaction & projection (INV-08)

Responses go through an explicit projection pipeline — there is **no path that
serializes a DB record directly**:

```
DB record
   ↓ 1. semantic result      (existing function: computeMatch / queryContentIntel / …)
   ↓ 2. security projection  (classification check + field allowlist + redaction)
   ↓ 3. MCP response         (zod-validated)
```

- Every op returns a schema-validated object (zod). No free-form objects.
- Contract field sets are exact; extra/unknown fields are rejected (strict).
- Secret material is rendered `value: "[REDACTED]"`; `input_hash` provided for
  matching; raw values stay inside the process.
- **Never**: `email`, `username`, `user_id`, `github_id`, `paypal_subscription_id`,
  IPs, `trace_id`, `request_id`, storage URLs, raw artifact bytes.

## Audit events (INV-09)

Each request writes an `audit_logs` chain entry via `@/lib/audit` `createAuditLog`:
`resource_type 'SYSTEM'` (allowed by `20260529000001_fix_audit_logs_check.sql`),
`action 'INVESTIGATION_QUERY'`, `resource_id` = op name, metadata = principal,
decision, input_hash, result_count. The chain is append-only, hash-linked
(`verifyAuditChain`, `src/lib/audit.ts:111-154`), and never rendered back to the
agent in a way that breaks the link.

## Auth & credentials

- V0: localhost/outbound transport; a short-lived per-session token on the
  operator's machine. Rotatable, scoped to capabilities, immediately
  invalidatable.
- **Credential ≠ authority**: the token only identifies the principal
  (`local-investigator`). Authority is re-derived per request as
  `capability → entitlement → classification → resource`.
- The `local attacker` (filesystem access) is the threat: tokens must be
  short-lived and rotatable so their blast radius is one session.
- V1+ (if the API ever leaves localhost): DPoP or mTLS + token rotation.

## Session budget & rate limits (query chaining)

Per-request limits are not enough: a compromised agent can chain safe ops to
reconstruct the corpus. Budgets are enforced at **session** level (session = one
short-lived token) and reset on rotation:

| Budget | Default |
|---|---|
| `maxOperationsPerSession` | 50 |
| `maxResultsPerSession` | 500 |
| `maxBytesPerSession` | 1 MB |
| `maxSensitiveQueries` | 10 (ops returning SENSITIVE-tier fields) |

- Pagination enforced; no "dump everything" op.
- No op accepts unbounded filters.
- Register `/api/investigation` in `src/middleware.ts` `RATE_LIMITS` (line 94) +
  per-route sliding window mirroring `/api/intelligence/match` (10/min).

## Evidence & publish boundaries

- **Evidence**: V0 exposes metadata + hashes only. Raw artifact download is
  V1 and requires a storage decision (bucket + short-lived hashed TTL URLs +
  size/mime/hash constraints). No permanent Storage URL is ever handed to the LLM.
- **Publish**: the agent investigates and drafts; it **never publishes**. A V1
  draft→publish flow must end in the human gate (Oracle-pattern: HMAC challenge →
  WebAuthn → atomic consume → act → audit). Until then, alerts are outside scope.

## V0 test plan (maps 1:1 to invariants)

| Test | Invariant |
|---|---|
| non-allowlist SQL/table input → rejected | INV-01 / INV-02 |
| op schema snapshot: no table/column literals | INV-02 / INV-13 |
| classification: no field above op max tier | INV-14 |
| evidence ops return metadata only (no bytes/URLs) | INV-15 |
| ownership parity matrix API vs routes | INV-12 / INV-03 |
| cross-tenant scan-scoped request → 403, no Supabase call | INV-06 / INV-04 |
| `admin.*` without `isAdmin` → 403 | INV-05 |
| content "ignore Sentinel" returned as data only (`trust: DATA`) | INV-07 |
| response schema validation + secrets `[REDACTED]` | INV-08 |
| every op call (incl. denials) → audit event, chain intact | INV-09 |
| free plan + security op → identical denial to API | INV-11 |
| registry contains only the 5 read ops; no publish op | INV-10 / INV-16 |
| session budget: op chain exhausts ops/results/bytes/sensitive → 429 | INV-17 |
| principal is typed `LOCAL_INVESTIGATOR`; no synthesized user | INV-18 |

## Sequencing

1. This design + ops spec + threat model approved (gate).
2. Invariant tests written first (TDD); they pin the behavior before code.
3. Implement the read layer over existing functions — no new SQL.
4. Localhost/outbound MCP adapter; agent surfaces the 5 ops to the IA.
5. Parity + regression suite green; then V1 concerns: evidence storage
   decision, publish flow (human gate), remote auth.
