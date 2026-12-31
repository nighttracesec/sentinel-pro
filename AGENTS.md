# Sentinel Architecture

## Core Philosophy

> **Products share intelligence, not identity.**
>
> Detection and reasoning algorithms should be shared whenever they are product-agnostic.
> Product workflows, security boundaries, user experience, and deployment models intentionally
> remain independent.

---

## Deployment Model (Sentinel Cloud)

**This is the single source of truth. Do not invent a second deploy path.**

| Fact | Value |
|---|---|
| Production branch | `master` |
| Production deployment | Vercel **Git Integration** (a push to `master` deploys) |
| Production schema | Supabase, migrated by `ci.yml` on push to `master` only |
| Worker deployment | `deploy-worker.yml` on push to `master`, path `packages/worker/**`, via Render API |
| `main` | Development/integration branch. Tested by CI, but **never** deploys and **never** mutates production. |

Rules:

1. **Do not migrate the workflow to `main`.** `master` is deliberately the production branch.
2. **Do not add a `vercel deploy --prod` step back into CI.** It cannot work (the `VERCEL_TOKEN` repo
   secret is stale, so the Vercel API returns `Project not found`) and it was previously masked by
   `continue-on-error: true`, which let the pipeline report success while production was untouched.
3. **Never mark a production deploy as best-effort.** If a deploy step is ever reintroduced it must be
   blocking, scoped to `master`, and use a valid token.
4. **Do not delete branches, add auto-merges, or change the Vercel Production Branch.**
5. Promotion is a single act: verify locally, commit, `push master`. Vercel ships it.
6. After any push to `master`, verify production behaviour with a live probe. A green CI run does
   **not** imply the change is serving.

---

## Four-Layer Model

```
       Infrastructure
             ↑
       Sentinel Core
  ┌──────┬────┴────┬──────┐
  │      │         │      │
Detection  Context  Shared
 Engine   Intell.  Utils
 (Pure)  (Algo.)    │
          ↑         │
     Context        │
   Providers        │
(product-sp.)       │
             ↑
       Product Experience
```

### 1. Infrastructure
Persistence, orchestration, workers, storage, transport, encryption.

Owns:
- Job/scan orchestration
- Database access and caching
- Message queues and webhook delivery
- File system operations and temp directories
- Cryptographic operations (encryption, signing)
- Configuration loading and rule loading
- CLI local storage (Signal Vault)

Does NOT own:
- Detection algorithms
- Analysis or reasoning logic
- UI rendering

### 2. Sentinel Core
The reusable engine shared across products. Contains three sub-layers.

#### 2a. Detection Engine
Reusable detection algorithms and signatures. Scans files/code and produces raw findings.
No product context required.

Owns:
- AST inspection (JS/TS, Go, Python, Rust)
- Secret and credential pattern matching
- Threat intelligence and IOC matching (C2 domains, malicious URLs)
- Typo-squatting detection (Damerau-Levenshtein)
- Vulnerability database and CVE matching
- Lifecycle script analysis (package.json dangerous scripts)
- Lockfile poisoning detection
- Registry config integrity checks (.npmrc, .yarnrc)
- Binary/WASM/entropy/unicode analysis
- File classification (binary vs text)
- Supply chain adapter logic (npm, pip, docker)
- PowerShell encoded command detection
- Shell pipe-to-exec detection (curl|bash, wget|sh)
- Self-destruct pattern detection

Does NOT own:
- Orchestration or workflow
- Product-specific business logic
- UI or presentation
- Persistence decisions

#### 2b. Context Intelligence (Pure Algorithms)
Reusable reasoning and correlation algorithms. Consume findings together with normalized
context supplied by a product-specific provider. Product-agnostic.

Owns:
- Confidence scoring and signal accumulation
- Kill chain correlation
- Risk scoring and band classification
- Semantic deduplication and normalization

Does NOT own:
- Product-specific context (it receives context, does not fetch it)
- Persistence
- UI

#### 2c. Context Providers (Product-Specific)
Wrappers that supply product-specific context to the pure algorithms above. Live in each product.

Owns:
- Threat memory with product-specific persistence
- Author baseline (needs Cloud PR history DB)
- Historical PR correlation
- Reputation data sources
- Policy storage and retrieval

Does NOT own:
- The algorithms themselves

### 3. Product Experience
UI, workflows, integrations, and product-specific behavior.

Owns:
- Cloud dashboard and visualization
- PR webhook auto-scan
- Executive report building
- Engine coverage disclosure
- MCP/MSP agent integration (CLI)
- OS Guard shell interception (CLI)
- Interactive CLI hub
- Baseline management and integrity manager (CLI)
- Oracle merge enforcement and server UI
- Plan/pricing display
- User authentication and session management

Does NOT own:
- Detection algorithms
- Infrastructure plumbing

## Product Identity

Cloud, CLI, and Oracle are **intentionally different products**, not free/paid editions of
the same application.

| Product | Purpose | Engine |
|---|---|---|
| **Sentinel Cloud** | Answers "What is wrong with this PR?" Premium analysis engine with dashboard and team collaboration. | Sentinel Core + Cloud Runtime |
| **Sentinel CLI** | Answers "Can my AI agent use Sentinel locally?" Free developer/agent integration tool with local monitoring. | Sentinel Core (Lite runtime) |
| **Sentinel Oracle** | Answers "Can an unauthorized merge reach production?" Isolated merge-control server with enforcement. | Sentinel Core + Oracle Runtime |

Oracle builds on top of Sentinel Core with additional capabilities (deeper context, historical
persistence, temporal correlation, merge enforcement) that are specific to its deployment model.
It is not simply "another consumer" of the same engine.

Oracle Runtime is intentionally isolated from developer workstations. This isolation is a
**security boundary**, not merely a deployment choice.

### Principle: Feature Differences Are Expected

Products may intentionally expose different capabilities. A feature existing in one product
and not another is **not** an architectural inconsistency.

Before moving code between products, ask:

> **Is this reusable detection or reasoning logic?**
> → Yes: move to Sentinel Core.
> → No: it is a product-specific capability. Leave it in its product.

> **Does moving this code weaken a product's security boundary?**
> → Yes: keep it inside that product.
> → No: proceed.

Do not move code simply because it is duplicated. Only extract when architectural ownership
is clear.

## Dependency Rules

```
Infrastructure
    ↑
Detection Engine
    ↑
Context Intelligence
    ↑
Product Experience
```

Rules:
- Product Experience **may** depend on Context Intelligence and Detection Engine.
- Context Intelligence **may** depend on Detection Engine.
- Detection Engine **must not** depend on Context Intelligence or Product Experience.
- Infrastructure **must not** depend on Product Experience.
- Sentinel Core **must never** import from Cloud, CLI, or Oracle packages.

## Code Ownership

| Directory | Layer | Product |
|---|---|---|
| `packages/worker/core/scanner/` | Detection Engine + Context Intelligence + Infrastructure | Cloud |
| `src/core/engine/` | Cloud wrappers and re-exports | Cloud |
| `@sentinel/core-scanner/` (sibling dir) | Sentinel Core (immature) | All |
| `src/core/lite/` | Product Experience (LiteScanner, intentionally degraded) | CLI |
| `src/cli/` | Product Experience + Infrastructure | CLI |
| `src/app/`, `src/components/` | Product Experience | Cloud |
| `packages/` | Various | Cloud |

## Migration Roadmap

Ordered by risk (lowest first). Every extraction must satisfy:

- **Zero behavior change**
- **Identical findings**
- **Identical scores**
- **Identical confidence**
- **Identical APIs for consuming products**

### Phase 1 — Consolidate Threat Intelligence
- Deduplicate C2 domain lists from 4 sources into Sentinel Core.
- Sources: `packages/worker/core/scanner/threat_intel.js`, `src/core/engine/threat_intel.js`,
  `@sentinel/core-scanner/src/threat_intel.ts`, CLI `supply_chain_shield.ts:30`.
- Risk: None. Pure data consolidation.

### Phase 2 — Extract Shared Detection Rules
- Move generic detection rules from CLI `supply_chain_shield.ts` into Sentinel Core:
  - PowerShell encoded command detection
  - Shell pipe-to-exec detection
  - Self-destruct pattern detection
  - Lifecycle/phantom/typo/direct-URL dependency detection
- Also move lifecycle_filter, lockfile_filter, config_integrity, detectors from worker into Sentinel Core.
- CLI and Cloud keep importing from shared engine. Zero behavior change.

### Phase 3 — Extract Shared Utilities
- Move file_classifier, sanitizer, magic_bytes into Sentinel Core.
- Low risk. Pure utilities.

### Phase 4 — Converge Kill Chain
- Unify Cloud kill_chain_builder and CLI buildKillChains into Sentinel Core.
- Same algorithm, different chain definitions. Both import from shared.

### Phase 5 — Extract Confidence Engine
- Move Confidence Scorer into Sentinel Core.
- Pure algorithm: signal accumulation, intent grouping, campaign fingerprinting.
- Verify product-agnostic by testing with non-Cloud finding sets.

### Phase 6 — Extract Risk Engine
- Move Scoring Engine, Risk Orchestrator, Semantic Normalizer into Sentinel Core.
- Same verification as Phase 5.

### Phase 7 — Converge AST Inspector (High Risk)
- Merge `packages/worker/core/scanner/ast_inspector.js` (827 lines, JS)
  with `@sentinel/core-scanner/src/ast_inspector.ts` (477 lines, TS).
- Requires careful diff and test coverage.

### Phase 8 — Evaluate Context Providers (Probably Don't Move)
- Threat Memory, Author Baseline, Historical PR correlation, Reputation Layer.
- These depend on product-specific persistence. The algorithms may be shareable,
  but the providers should stay in each product.
- Decision: likely keep in product directories.

### Never Extract
- LiteScanner (intentionally degraded by design — product decision)
- CLI OS Guard, Integrity Manager, Baseline Management
- Cloud Dashboard, Report Builder, Engine Coverage
- Oracle merge enforcement, server UI, Oracle Runtime

---

## Security & Reuse Invariants

Security-relevant invariants. Do not "optimize" them away; any change requires an
explicit, documented security decision.

### Fail-Closed Severe Gate (TC-02)

Severe findings are a hard floor, never a score adjustment:

- Canonical severity is normalized from numeric 0-10 to `CRITICAL/HIGH/MEDIUM/LOW/INFO`
  in the shared `risk_orchestrator` before scoring.
- A `CRITICAL` finding (or `HIGH` with `riskLevel>=9`, or `CRITICAL` with
  `EXFILTRATION`/`EXECUTION`/`MALICIOUS`/`LOCKDOWN` intent) **floors the aggregate
  score to the BLOCK threshold**. One severe finding can never land below threshold
  and surface as `REVIEW` — it must be a hard `BLOCK`.
- Scores use the canonical 0-1 scale; the fail-closed regression asserts
  `impactScore >= 0.7` (BLOCK) for severe scenarios.
- Product and worker copies of `risk_orchestrator` must stay byte-identical
  (parity preserved) — changes go to BOTH copies at once.
- Guard: `fail_closed_verdict_regression.test.ts` A2.

### Cache Facts, Not Trust Decisions

Shared caches (e.g. Content-Intel N3.3) may reuse analysis of immutable artifacts
across customers. They must NEVER reuse a customer's *decision* ("package X is
CLEAN for customer A"); decisions depend on tenant context/policy.

Reuse tiers:

| Tier | What may be reused | Example |
|---|---|---|
| Globally reusable | Facts derived only from immutable artifact content | content-hash → AST facts, postinstall/dynamic-import, evidence samples |
| Reusable within a repo | Derived analysis of the repo snapshot | file AST, provenance subgraphs, scan of unchanged files |
| NEVER globally reusable | Tenant policy, decision, trust, authorization, customer context | per-tenant verdicts, risk policy, allowlists |

### Cache Invalidation Semantics

TTL is a safety net, never the correctness mechanism. Semantic changes invalidate
immediately:

- Cache key must include `artifact_hash` + `parser_version` + `analysis_version` +
  `capability_spec_version`. A change in any version component forces re-analysis.
- Content-Intel already enforces: `verified=true`, decisive state, identical
  `scannerVersion`, age < TTL, and corroboration by >= `MIN_CORROBORATION` distinct
  real contributors for decisive states. Preserve these; TTL only bounds staleness
  absent a known semantic change.
- Use `cost profile` instrumentation (see `scan_profiler.ts`) to size concurrency and
  revalidation budgets — profile data is debug/observability only (ADR-0009), never
  detection or decision input.

---

## Sentinel Security Research (local data — NEVER commit)

## Sentinel Security Research (local data — NEVER commit)

The security-research pipeline (`scripts/research/repo_audit_runner.ts`,
`pr_creator.ts`) audits public repos and generates per-repo artifacts under
`scripts/research/audits/`. Those artifacts are **generated data, gitignored**.

The **aggregate tracker** (projects → findings → PR status; the future source of
the "Security Research" page on the website) lives **OUTSIDE this repository**:

```
%USERPROFILE%\.sentinel\research-tracker.json   (Windows)
C:\Users\sleyt\.sentinel\research-tracker.json  (this machine)
~/.sentinel/research-tracker.json               (macOS/Linux)
```

Hard rules:

1. The tracker file/directory must **never** be copied into this repo or committed
   anywhere. It is the private commercial asset for the website page.
2. `scripts/research/audits/` and `scripts/research/pr_bodies/` are gitignored
   generated data — do not commit them either.
3. To view the local table: `type %USERPROFILE%\.sentinel\research-table.md`.
4. Tooling: the runner auto-records scans via `research_tracker.ts` (`--no-tracker`
   disables it). `pr_creator.ts` records PR status and requires an explicit `--yes`
   human gate (it never opens PRs automatically). `tracker_cli.ts` shows the local
   table/stats (`--show`), refreshes PR state from GitHub (`--refresh`), and records
   maintainer outcomes as training data (`--mark`). Update the tracker, never commit it.
5. **No emojis in PRs or maintainer-facing artifacts.** PR bodies, `report.md`,
   `confidence.md` and any narrative text sent to a repository must be emoji-free.
   `repo_audit_runner.ts` (stripEmoji) and `pr_creator.ts` sanitize messages/impact/
   remediation before rendering. Raw code snippets and diffs are evidence and are
   not rewritten.
6. **PR framing is "supply-chain hardening", never "security issue".** Maintainers
   react defensively to vulnerability claims; these changes are risk reductions.
   `pr_creator.ts` titles are neutral (`Pin GitHub Actions to immutable SHAs` /
   `Harden CI/CD supply chain (N recommendations)`) and the body is short: one
   intro line, an "Affected workflows:" bullet list, "No behavioral changes
   expected. Only immutable SHA pinning and hardening fixes.", and the sign-off
   "Prepared with Sentinel after manual review." Never include the full diff or a
   per-finding list in the PR body (GitHub shows the diff), and never use phrases
   like "security issue found".

If a future session is unsure whether something is the tracker, the tracker is the
JSON at `%USERPROFILE%\.sentinel\research-tracker.json` — a single file outside git.
