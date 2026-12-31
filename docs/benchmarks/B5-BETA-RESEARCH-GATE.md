# B5-Beta Research Gate

**Status:** Research complete; promotion blocked pending a canonical full rerun.

## Purpose

B5-Alpha is a strong controlled candidate, but its present evidence is not yet
sufficient to claim a production promotion or a competitive win over GuardDog.
This gate separates a real detection improvement from an apparent improvement
caused by a changed artifact budget or evaluation population.

## Evidence Reviewed

| Artifact | What it establishes |
| --- | --- |
| `B5_CONTROLLED_VALIDATION_REPORT.json` | On B4's fixed evaluable population, C1 + C2-C adds 41 TP and 5 FP: F1 88.01% to 88.41%, FPR 6.40% to 6.48%, with zero TP-to-FN regressions. |
| `B5_STRICT_COMMON_UNIVERSE_HEAD_TO_HEAD.json` | On 12,110 packages shared with GuardDog, Sentinel is 88.41% F1 (6.48% FPR) versus GuardDog at 91.92% F1 (3.39% FPR). Sentinel still has 188 unique catches; GuardDog has 342 unique catches. |
| `b5-gap-forensic-table.json` | Of 380 GuardDog-only misses, 378 have `UNKNOWN` intent. The principal gap is correlation/arbitration, not simply missing detector hits. |
| `B5-COUNTERFACTUAL-MATRIX-REPORT.md` | C1 + C2-C is the best currently validated low-collateral candidate. |
| `b5-alpha-final-report.json` | The actual B5 full scan ran under a different artifact policy: 5 seconds and 512 KB per entry. |
| `b4-final-30s-2mb-report.json` | B4's canonical full scan used 30 seconds and 2 MB per entry. |

## Current Finding

The controlled B5 result is promising and should remain the champion for the
next experiment. It is **not a clean full-run comparison** with B4 because the
actual B5 full scan used a shorter timeout and smaller artifact cap. A direct
reconciliation found 74 package artifact-status changes between the two runs.

Therefore, the following statements are supported:

- C1 + C2-C is a controlled improvement on the fixed B4 population.
- The B5 test suite is deterministic and passes its 15 dedicated tests.
- Sentinel has not yet surpassed GuardDog on the strict common universe.

The following statements are not yet supported:

- B5-Alpha improves the full 13,444-package benchmark under one canonical policy.
- Sentinel is ready for production promotion based on B5 results alone.
- Sentinel is number one against GuardDog.

## GuardDog-Only Failure Clusters

| Cluster | Packages | Research implication |
| --- | ---: | --- |
| Evidence present but verdict PASS | 175 | Improve semantic correlation and arbitration without promoting generic evidence. |
| No local evidence and UNKNOWN intent | 141 | Treat as artifact/data availability or metadata enrichment work, not a local-code detector claim. |
| UNKNOWN path scoring | 42 | Test evidence-path weighting with explicit counterfactuals. |
| Typosquat naming | 20 | Evaluate separately as identity/metadata evidence with its own FPR budget. |
| Other suspicious paths | 2 | Review individually; do not generalize from two samples. |

## B5-Beta Gate

No additional primitive, threshold, policy, ground-truth, corpus, or benchmark
change is permitted until this experiment has been run and archived:

1. Run the current B5-Alpha candidate over the full canonical 13,444-package
   corpus using the B4 policy: 30 seconds, 2 MB, the same artifact manifest,
   and the same classification policy.
2. Produce package-level reconciliation against the B4 canonical run,
   including TP-to-FN, FN-to-TP, TN-to-FP, FP-to-TN, and artifact-status
   transitions.
3. Recompute F1, precision, recall, FPR, MCC, BLOCK FPR, and no-artifact rate
   from that one policy-controlled evaluation.
4. Re-run the B5 primitive suite, engine suite, red-team suite, and the
   no-artifact stability check without changing their fixtures.

## Promotion Requirements

The candidate may enter B5-Beta only when all of the following are measured on
the canonical full run:

| Requirement | Gate |
| --- | ---: |
| TP-to-FN regressions | 0 |
| F1 change versus canonical B4 | Positive |
| FPR change versus canonical B4 | At most +1.00 pp |
| BLOCK FPR | No worse than B4 |
| No-artifact rate | No regression |
| Determinism | 100% |
| Evidence attribution tests | 100% |
| Existing benchmark degradation | No metric worse by more than 2.00 pp |

## Next Research Order

1. Canonical policy-controlled B5 rerun.
2. Analyze the 342 GuardDog-only packages from the strict common universe,
   blind to their individual labels while forming hypotheses.
3. Rank only counterfactual candidates by full metric deltas, including
   collateral FP cost and unique recoveries.
4. Implement exactly one winning hypothesis in a new isolated branch after
   the ranking is frozen.
5. Run an independent blind corpus before any production promotion.

## Decision

**B5-Alpha is retained as the research champion. It is not promoted yet.**
The current limiting factor is evaluation comparability, followed by
correlation/arbitration of already-observed evidence. The next useful result is
not another optimistic percentage; it is a reproducible canonical full run.
