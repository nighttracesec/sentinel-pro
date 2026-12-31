# ADR-0009: The Feedback Frontier — Human Verdicts Never Alter the Engine

## Status

Accepted. Enforced by code structure and the validation gate.

## Context

Sentinel Cloud collects human verdicts on scan findings: a reviewer marks a
finding TP / FP / TN / FN / UNKNOWN / IGNORED, and an analyst labels whole-PR
outcomes (PASS / REVIEW / BLOCK). This feedback is incredibly valuable — and it
is also the **primary poisoning vector** for a security product.

An attacker does not need to beat the detectors. The attacker only needs to
flood the feedback channel: 200 fake accounts voting FP on real findings
(e.g. `npm install evil-package`) would, in a feedback-driven engine, teach the
engine to ignore that signal. Every feedback collection point is therefore an
attack surface on the engine itself.

Naive "learn from what users confirm" designs are self-correcting at best and
silently weaponizable at worst:

- A user presses "confirm as true positive" and the engine raises a threshold
  → an attacker who can reach the button controls the engine.
- A large customer mislabels a batch → one org's bias becomes every org's model.
- `timeToDecide`, if consumed by the engine, lets an attacker measure exactly
  how much analyst time each disinformation event costs.

We reject all of these. The engine must be **deterministic** between releases.

## Decision

### The only allowed data flow

```
Users → Shadow Mode → Ground Truth → Dataset → offline research
        → new engine version → tests → golden masters → release
```

- Feedback from users/analysts flows into **datasets for offline research**.
- The engine changes **only through a released, tested engine version**.
- **Never** `User → Feedback → Engine changes at scan time`.

### Hard invariants (verified in code)

1. **The detection/scoring path never reads feedback.**
   `src/core/engine/`, `src/lib/scanner/`, and `packages/worker/core/scanner/`
   do not import `local-db` and do not query `finding_feedback`. Verified by
   import graph and grep (ADR date).

2. **Feedback is write-only at the product layer.**
   The UI and `POST /api/forensics/feedback` only insert rows
   (`recordFeedback`). Nothing in that path returns weights, thresholds, or
   severity overrides to the scanner.

3. **Feedback is read only for offline analytics.**
   `calibration-store` aggregates verdicts for the calibration report
   (`computeCalibrationFromDb`, `/api/calibration`). The output of that report
   informs *human researchers*, never the running engine.

4. **Engine parameters are baked constants, not tunable state.**
   The worker carries a static `CALIBRATION_VERSION` (see
   `packages/worker/core/scanner/data_contract.js`). There is no persistence
   layer in the engine and no hot-update path for detector parameters.

5. **Golden masters gate release.**
   `validate-engine --ci` runs unit tests, golden-master differential, false
   positive corpus, attack regression, invariant tests, AST equivalence, and
   dual-anchor fixtures. A change that improves precision must not regress the
   golden corpus. This is the *only* mechanism by which new engine versions
   ship.

### What feedback IS allowed to do

- **Calibration measurement (never adjustment):** confidence calibration (ECE,
  coverage) and per-detector precision/FP-rate are computed from feedback and
  reported to humans. They do not feed back into scores.
- **Dataset construction:** decided findings seed the ground-truth dataset that
  offline research consumes before proposing a new engine version.
- **PR-level evaluation:** per-PR verdicts (PASS / REVIEW / BLOCK) and the
  "bloqueados X de Y PRs" KPI are client-facing evaluation, not engine input.

### What feedback is NEVER allowed to do

- Modify detector weights, thresholds, severities, or risk levels at scan time.
- Train or fine-tune any model during a scan.
- Influence `timeToDecide` collection semantics (analytics only).
- Profile individual users for decision-making (no per-user weight).

### Temporal ground truth (future work, same frontier)

Shadow mode adds a temporal dimension: a PR that WOULD-BLOCK and is later
merged + hits a CVE is gold for the offline dataset. This data is **still**
research input only — it feeds the next released engine version, not the
running one.

## Consequences

### Positive

- **Poisoning is economically useless:** an attacker who controls 200 votes
  can distort the calibration *report* but cannot move a single detection.
- **Determinism:** identical PRs produce identical findings between engine
  versions — a hard requirement for differential (golden) testing.
- **Auditable change:** every engine change is a diff reviewed through the
  validation gate, not a silent online shift.
- **Trust for PR authors:** the verdict a PR author sees cannot be quietly
  rewritten by anyone's past behavior.

### Negative

- **Slower to adapt:** valuable signals from feedback must wait for an offline
  research cycle + release. This is the cost we accept for a security product.
- **Calibration report lag:** analysts may see the engine "repeat the same
  mistake" for a while even after it is labeled FP many times. The release
  cadence governs how fast this improves.
- **Data becomes read-only feedback:** the temptation to add a quick
  "decrease severity for this file path" rule at the product layer must be
  resisted; it would reintroduce the poisoning vector through the side door.

## Assumptions

- The validation gate (`validate-engine --ci`) is treated as the single release
  barrier. Bypassing it would invalidate the frontier.
- Analysts trust that their labels matter *eventually*, via the dataset, even
  though they never change the running engine.
- No feature will be added that lets end users (or a misconfigured org) express
  severity preferences that persist into scan-time decisioning.

## Related

- ADR-0007, ADR-0008 (data model context)
- `scripts/validation/validate-engine.ts` — the release gate
- `src/lib/db/stores/calibration-store.ts` — offline analytics only
- `src/app/api/forensics/feedback/route.ts` — write-only feedback endpoint
- `packages/worker/core/scanner/data_contract.js` — static `CALIBRATION_VERSION`
