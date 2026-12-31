# ADR-0010: Four Domains, One Direction — No Domain Consults Another During a Scan

## Status

Accepted. Enforced by code structure, the validation gate, and retention policy.

## Context

Sentinel Cloud collects, stores, and calibrates against real PR data. Over
time, three data families grew in the same persistence layer without an
explicit statement of *why* they must stay separate:

1. **Scan Results** — what the engine concluded (`scan_runs`, `scan_findings`).
2. **Human Feedback** — what reviewers decided about those conclusions
   (`finding_feedback`, `pr_outcomes`).
3. **Offline Calibration** — the aggregate analysis produced from 1 and 2
   (`CalibrationSnapshot`, `calibration.json/md`).

Each family is useful. The danger is not the data — it is **coupling**. The
moment the scan-time path reads any of these, Sentinel stops being a
deterministic engine and becomes a feedback-driven engine, reintroducing the
poisoning vector documented in ADR-0009 through a different door.

A fourth family is needed for operations, and must be declared *now* so it is
not silently folded into Ground Truth:

4. **Telemetry** — engine-only operational metrics (scan duration, cpu/network
   ms, files, patch bytes, cache hits/misses). Not a product feature. Not
   evidence. Not feedback.

## Decision

### Four domains, single-direction edges

```
                ┌─────────────────────────────────────────────┐
                │              PR SCAN (Runtime)              │
                │  reads: rules, heuristics, capability graph  │
                │  writes: scan results (evidence)             │
                └─────────────────────────────────────────────┘
                                  │
                                  ▼
                         ┌─────────────────┐
                         │   SCAN RESULTS  │  export → client JSON (permanent)
                         └─────────────────┘
                                  │           TTL 14d
                                  ▼
                                PURGE
```

```
  HUMAN FEEDBACK ──► OFFLINE CALIBRATION ──► REPORTS / DATASETS
                       (pure derivation, never read back)
```

```
  TELEMETRY (operational metrics only) ──► separate store / ops tooling
```

**There are no edges back into the scan.** Every edge points away from the
runtime.

### Invariants (verified at ADR date, re-verified by grep in CI)

1. **Runtime is write-only for results, read-only for rules.** The scan path
   (`src/core/engine/`, `src/lib/scanner/`, `packages/worker/core/scanner/`)
   does not import `local-db`, does not query `finding_feedback`,
   `pr_outcomes`, `scan_runs`, `scan_findings`, or any calibration snapshot,
   and does not read telemetry. Verified by import graph and grep.
2. **Ground Truth is ingest / export / purge only.** The harness and
   `/api/calibration` write results and feedback, export the client's JSON,
   and purge raw rows. They never read them into scan-time decisioning.
3. **Calibration is analysis only.** `calibrate()` / `computeCalibrationFromDb`
   derive aggregates for humans. Nothing in that path rewrites severities,
   weights, thresholds, or risk levels at runtime.
4. **Retention is mandatory.** All raw rows expire via `purgeExpiredRaw()`
   (default 14 days, one-knob override `SENTINEL_RETENTION_DAYS`). The client
   export is the permanent record; the DB is a temporary buffer.
5. **Export before purge.** The ordering is `export → verify → purge`. Purge
   never runs without a successful export first, so an exception cannot leave
   the client without data.
6. **No domain consults another during a PR scan.** A hypothetical
   `if (userRejectedThisFindingBefore) risk = 0` is an architectural violation,
   not a feature.

### Telemetry (declared, minimally implemented)

Telemetry carries operational metrics only: scan duration, cpu ms, network ms,
files, patch bytes, cache hit/miss. It is a separate store with no product
surface, never merged into Ground Truth or Feedback, and never consumed by the
scan. If it is ever added, it follows the same rule: write-only from the
runtime, read-only by ops tooling, same TTL discipline.

## Consequences

### Positive

- **Poisoning surface stays closed.** Feedback can corrupt a *report*, never a
  detection.
- **Determinism survives feature growth.** Any engineer who adds
  user-influenced behavior is immediately out of bounds; the frontier is
  documented, not just remembered.
- **Cost and compliance stay bounded.** Short TTL bounds storage, backups, GDPR
  surface, and legal liability. Raw data does not accumulate indefinitely.
- **Optimization is provable.** With telemetry declared, a claim like "this
  reduces cost" must be answerable with numbers from the operational domain,
  not anecdotes.

### Negative

- **Learning must wait for a release cycle.** Feedback improves the engine only
  through offline research + the validation gate (same cost as ADR-0009).
- **Data is not a product.** A customer cannot "query their calibration data"
  from Cloud; if they want their own data science, they own the JSON export.

## Assumptions

- `validate-engine --ci` remains the single release barrier.
- New persistence is placed in one of the four domains; a table that serves two
  domains is a violation and must be split.
- Telemetry stays out of the product surface and out of Ground Truth.

## Related

- ADR-0009 — the feedback frontier this ADR extends into storage/retention
- `src/lib/ground_truth/retention.ts` — TTL policy + `purgeExpiredRaw`
- `src/lib/ground_truth/schema.ts` — the three-domain data model header
- `src/lib/db/stores/calibration-store.ts` — offline analytics only
- `scripts/ground_truth/calibration_harness.ts` — export → verify → purge
- `src/app/api/calibration/route.ts` — write-only ingest / read-only report
- `src/__tests__/db/retention.test.ts` — TTL enforcement tests
