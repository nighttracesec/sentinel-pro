# Sentinel Investigation API — v0 Operation Specifications

Status: **FROZEN — implemented and green.** Enforced by the 40-test
investigation suite (`src/__tests__/investigation/*`, incl.
`adversarial_hardening.test.ts`) plus typecheck. Companion to
`investigation_gateway_threat_model.md` (threats),
`investigation_gateway_v0_design.md` (architecture) and
`investigation_gateway_invariant_tests.md` (acceptance contract).

> Freeze rule: the contract below is what the registry (`registry.ts`), the
> route and the tests actually pin. Any schema change requires the suite to
> move first. The MCP/localhost adapter must be written against THIS surface,
> not against this document's older draft shapes.

This document defines the exact closed operation surface for the operator's
local agent. Governing principle:

> **The agent may request an operation; it may never choose how the data is
> obtained.**

The surface is intentionally minimal — two families, **five operations** — so
the blast radius of a compromised agent is computable and bounded.

## Principal (V0)

The agent is **not** a Sentinel user. It is a typed principal bound to the
operator:

```
principal:
  type       = LOCAL_INVESTIGATOR
  owner      = <operator's Sentinel identity (subjectId)>
  credential = short-lived local token (binds to this principal only)
  capabilities = static allowlist (below)
```

Authorization chain:

```
LOCAL_INVESTIGATOR
      ↓
operator subject (owner)
      ↓
isAdmin / plan entitlement of the OPERATOR
```

`isAdmin(...)` (`src/lib/admin.ts:31`) and `getEffectivePlan(...)`
(`src/lib/plan-gate.ts`) are evaluated for the **operator's real Sentinel
identity** — never for a synthesized/magic user. The gateway must not fabricate
an account to make existing code pass (that would re-merge identity,
entitlement and capability). If the operator identity is not resolvable, the
gateway fails closed.

| Family | Ops | Caller | Max data tier |
|---|---|---|---|
| `admin.*` | `admin.get_customer_metrics`, `admin.get_customer_trends` | operator + `isAdmin` | INTERNAL |
| `security.*` | `security.list_incidents`, `security.get_incident`, `security.reputation_lookup` | operator | SENSITIVE (metadata only) |

There is no grant/issue path in V0 — the capability set is static per principal.

## Data classification tiers

| Tier | Definition | Agent access | Example fields |
|---|---|---|---|
| PUBLIC | published community alerts | read | (none in V0 — no publish path yet) |
| COMMUNITY | aggregated / declassified security intel | read | dependency, ecosystem, severity, confidence, observation counts |
| INTERNAL | operational admin metrics | read (operator) | activeCustomers, byPlan, churnedCustomers |
| SENSITIVE | evidence **metadata** (hashes, signals) | read as metadata only | incidentId, contentHash (sha512), signal detail |
| SECRET | raw artifacts, credentials, PII, tenant rows | **never** | raw evidence bytes, email, username, user_id, tokens, IPs |

Rule: an operation may return only fields with tier ≤ its max tier. The response
projection enforces this per field (INV-14).

## Session budget (query-chaining mitigation)

Per-request limits are not enough — a compromised agent can chain safe ops
(`list_incidents` → `get_incident` × N) to reconstruct the corpus. Budgets are
therefore enforced at **session** level (session = one short-lived token):

| Budget | Default | Enforcement |
|---|---|---|
| `maxOperationsPerSession` | 50 | any op; 429 on exhaustion |
| `maxResultsPerSession` | 500 | rows/objects returned |
| `maxBytesPerSession` | 1 MB | response bytes |
| `maxSensitiveQueries` | 10 | ops returning SENSITIVE-tier fields |

Budgets reset on token rotation. These are the defense-in-depth layer that
does not depend on each op being perfect in isolation.

## Operation contracts (FROZEN — matches `registry.ts` + tests)

### `admin.get_customer_metrics`
- **Family/tier:** admin / INTERNAL. **Caller:** operator + `isAdmin`.
- **Input:** `{}` (no parameters in V0).
- **Output (all INTERNAL):**
  `{ period: {start,end}, newCustomers, activeCustomers, churnedCustomers, downgradedSubscriptions, delinquent, byPlan: {FREE,PRO,TEAM,PRO_QUANTUM,ENTERPRISE} }`
- **Binding (real):** `getSupabaseAdmin` → `profiles` aggregate counts.
  `newCustomers` = profiles with `created_at >= 1970-01-01`; `activeCustomers` =
  profiles with `created_at < now`.
- **Known V0 gap (documented, not hidden):** `churnedCustomers`,
  `downgradedSubscriptions`, `delinquent` and `byPlan` are **0 / zeroed** until
  the accounting pipeline (`billing_events` aggregation) lands. The schema is
  frozen; the values will be filled by that pipeline without changing shape.
- **Blast radius (compromised agent):** aggregate counts only; no identity, no
  row-level data. **LOW.**

### `admin.get_customer_trends`
- **Family/tier:** admin / INTERNAL. **Caller:** operator + `isAdmin`.
- **Input:** `{ start, end, granularity?: 'day'|'month' }` (`start`,`end` required).
- **Output (all INTERNAL):** `{ period: {start,end}, granularity, points }`.
- **Binding (real):** reads the same `profiles` aggregates over the window.
- **Known V0 gap (documented, not hidden):** `points` is `[]` until the time-series
  pipeline lands. Schema frozen; `points` filled later without changing shape.
- **Blast radius:** aggregate time series only. **LOW.**

### `security.list_incidents`
- **Family/tier:** security / COMMUNITY. **Caller:** operator.
- **Input:** `{}` (no filters in V0).
- **Output (all COMMUNITY):**
  `{ incidents: [{ dependency, ecosystem, packageName, version, firstObserved, lastObserved, severity, observations, corroborations, corroborated }] }`.
  `dependency` = pool identity `ecosystem/package@version`; `version` is included
  so the agent can chain to `reputation_lookup(package, version)`.
- **Binding (real):** `getAllEvidenceObservations` →
  `computeDependencyIntelligence` (`content_intel_dashboard.ts:250`) → rollups
  **reduced** to summaries (H-04). Internal hashes, artifact counts and evidence
  blobs never reach the surface.
- **Blast radius:** aggregated community intel, no tenant linkage. **LOW–MED.**

### `security.get_incident`
- **Family/tier:** security / **SENSITIVE metadata only**.
- **Input:** `{ incidentId }` — **only** the incidentId returned by
  `list_incidents` (the pool's `packageIdentityHash`). No free-form
  `package`/`ecosystem`/`evidenceId` variants.
- **Canonical incident identity:** `incidentId` = pool `packageIdentityHash` =
  `sha256("ecosystem/package@version")` (`derivePackageIdentity`, signals.ts).
  Deterministic, non-guessable: `get_incident` cannot enumerate the corpus — the
  agent must already hold an id from `list_incidents`.
- **Output:** `{ incidentId, contentHash, riskBand, firstSeen, lastSeen, signals,
  observations: [{ description, trust:'DATA' }] }`.
  - `contentHash` = first observation's `contentId` (sha512 as stored).
  - `observations[].description` = the observation's own description when present,
    else a real-field summary `"{state} — N alerts, M deltas"` (the pool stores
    verdict + structured evidence, not free-form text). `trust` is always `DATA`.
- **Binding (real):** `getObservationsByPackage` (`content_intel_evidence.ts:581`).
- **Constraints:** returns **metadata and hashes only** — never raw bytes, never
  a storage URL (no object storage exists in V0).
- **Blast radius:** bounded metadata + content hashes for one known incident.
  **MED.**

### `security.reputation_lookup`
- **Family/tier:** security / COMMUNITY. **Caller:** operator.
- **Input:** `{ package, version }` (both required).
- **Output:** `{ package, version, reputation: 'malicious'|'suspicious'|'trusted'|'unknown', score, signals: [{type,severity}], lastUpdated }`.
- **Binding (real):** `getCachedPackageReputation(name, version)`
  (`reputation_cache.ts:62`) — the reputation cache is **version-pinned**
  (`name@version`) and has **no ecosystem dimension**, so the frozen contract is
  `{ package, version }`. An unknown/absent cache entry returns `reputation:
  'unknown'`, `score: null`.
- **Blast radius:** package reputation only. **LOW.**

## Cross-cutting enforcement (every op)

Dispatch gate order (matches `registry.ts` — the tests pin each gate):

1. contract lookup (unknown op → 400) → 2. input allowlist (off-contract fields →
   400) → 3. required fields (400) → 4. SQL marker scan (400) → 5. `isAdmin` gate
   for `admin.*` (403) → 6. plan gate (FREE/missing → 403) → 7. capability gate
   (403) → 8. semantic execution (read-only) → 9. classification projection +
   secret redaction → 10. session budget (429) → 11. audit.
2. Audit: every outcome (200/400/403/429) appends `createAuditLog` with
   `resource_type 'SYSTEM'`, `action 'INVESTIGATION_QUERY'`, `resource_id` = op
   name, and `metadata { principal, outcome: permitted|denied, status,
   inputHash (sha256 of canonical {operation,input}), resultCount }`.
3. No op accepts SQL, a table name, a column name, pagination/filter fields, or an
   unbounded cursor. `limit/offset/cursor/page/filter/where/select/orderBy/
   groupBy` are rejected by the input allowlist (H-02).

## Explicit exclusions (V0)

- **No evidence download.** No object storage exists today (no buckets, no signed
  URLs); `download_evidence` would be net-new infrastructure. V0 exposes evidence
  **metadata only**. V1 depends on a storage decision (bucket + short-lived
  hashed TTL URLs + size/mime/hash constraints, modeled on the shared-access token
  and Oracle challenge-TTL patterns).
- **No publish.** The agent investigates and drafts; it **never publishes**. A
  draft→publish alert flow is net-new in V1 and must end in the human gate
  (Oracle-pattern: HMAC challenge → WebAuthn → atomic consume → act → audit).
- **No tenant/customer data.** `email`, `username`, `user_id`, `github_id`,
  `paypal_subscription_id`, IPs, `trace_id`, `request_id` never leave the process.
- **No SQL, no tables, no schema, no `fetch`/`url`, no shell.**
- **Not in V0 (deferred):** `security.match`, `security.ioc_lookup`,
  `security.exploit_path` — each is a separate surface to validate, classify,
  audit, rate-limit, test and fuzz; none is required by the business case.
  Reintroduce only when needed, each with its own full contract + tests.

## Blast radius summary

| Op | Compromised-agent worst case | Tier reached |
|---|---|---|
| `admin.get_customer_metrics` / `_trends` | aggregate counts + time series | INTERNAL |
| `security.list_incidents` / `reputation_lookup` | aggregated community intel | COMMUNITY |
| `security.get_incident` | metadata + content hashes for one known incident, no bytes | SENSITIVE (metadata) |
| (V1) evidence download | bounded artifact bytes (pending storage decision) | — |
