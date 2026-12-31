# Sentinel Competitive Optimization Plan: B5-Beta to B6

**Decision:** Research plan complete. No Sentinel production code, B4 input, B5-Alpha implementation, corpus, ground truth, timeout, or artifact cap was modified while producing this plan.

## Scope and Research Contract

This plan converts the exact GuardDog-only gap in the strict common universe into a reproducible optimization program. It is deliberately not a plan to add a collection of rules.

The strict common universe contains 12,110 package/version keys. Sentinel B5-Alpha catches 4,538 malware packages and GuardDog catches 4,692. The marginal overlap is 342 GuardDog-only versus 188 Sentinel-only catches. These figures are valid only for this universe.

The B5-Alpha C1+C2-C result is a controlled candidate mapping over B4's canonical 12,111 valid-package population: +41 TP, +5 FP, +0.40 pp F1, +0.07 pp FPR, +0.0059 MCC, and zero TP -> FN or no-artifact regressions. It is a strong reference, but it is not a full new engine benchmark and must never be presented as one.

## Canonical Experiment Lock

scratch/benchmark/generate-competitive-optimization-artifacts.cjs rebuilds the planning artifacts from frozen evidence and aborts when its invariants do not hold. It never loads or modifies the production engine.

| Field | Frozen value |
| --- | --- |
| Dataset | NPMStudy Figshare 10.6084/m9.figshare.31869370 |
| Universe | strict-common-universe |
| B4 commit | 8a8178c06876ec03d026c3db654bb7ad46170662 |
| Sentinel candidate | B5-Alpha C1+C2-C |
| Canonical timeout | 30,000 ms |
| Canonical artifact cap | 2,097,152 bytes |
| Classification | PASS=benign; REVIEW/BLOCK=malware; NO_ARTIFACT excluded |
| GuardDog version in local rule forensics | 1.11.2 |

The authoritative SHA-256 hashes are in scratch/benchmark/output/competitive-342-clusters.json:

| Invariant | SHA-256 |
| --- | --- |
| Ground truth | b40516b2f36c7793503b81e94ffb864804351d61c58f433260fd9ccb8f92c1bc |
| Strict package universe | f0b681952c96968257f7652a603ba9fc34d145ca5b0198bac292a81ab6840978 |
| Benchmark policy | 411fb8fda0866b510d2a46c684c20dede0a8ca01a6addcba5ec2db2ead2bff8c |
| Sentinel baseline map | 949bd8726b0fee0ec8b4b4dfec9f48274ec2318c38a116a828a1fc276842f67b |
| GuardDog result set | fa6b0189451c5e330667713f877a784f82c42c0233df74a5ecc3e4505740ae8b |
| Package manifest | a1ffef1e855ef6cece0e88d8b53adcf6eae8c5c29504cf351c243867e5f3e7e8 |

Every candidate must compare these values before metrics are calculated. A changed value means FAIL - INCOMPARABLE EXPERIMENT, not a warning.

## Exact 342-Package Identity

The generator reconstructs each candidate from the B4 result map, frozen C1+C2-C package decisions, and GuardDog's matching package/version result. It verifies the following before writing output:

~~~text
count(GuardDog-only) = 342
unique(package + version) = 342
strict common universe = 12,110
canonical Sentinel valid population = 12,111
same package/version ground truth for every common entry
~~~

The 342 are deterministically partitioned by SHA-256 of the package key.

| Partition | Cases | Use |
| --- | ---: | --- |
| Exploration | 205 | Form hypotheses and simulations. |
| Validation | 68 | Evaluate a frozen hypothesis. |
| Reserved blind | 69 | Frozen until a selected hypothesis is implemented and validated. |

The reserved records omit individual GuardDog rules and Sentinel alerts. This preserves a forward holdout boundary. It is not a substitute for a fully independent future corpus because historical forensic artifacts already existed in the local workspace.

## Why GuardDog Currently Wins

GuardDog documents a model in which capabilities represent what code can do, threats represent suspicious indicators, and risk is formed from matching context. Some runtime and metadata threats form risks independently. Sentinel has a comparable evidence/intent architecture, so the useful question is whether Sentinel lacks an observable behavior or fails to join evidence it already has. See GuardDog's [rule-writing model](https://github.com/DataDog/guarddog/blob/v3/WRITING_RULES.md).

The following taxonomy covers only the 273 non-reserved records. It must not be extrapolated to the reserved blind 69.

| Root class | Cases | Share of visible partition | Meaning |
| --- | ---: | ---: | --- |
| Zero Sentinel signal | 135 | 49.5% | No alert in prior forensics. 99 are lifecycle-visibility shaped; 36 need behavior-first discovery. |
| Existing signal, missing correlation | 87 | 31.9% | Evidence exists but intent=UNKNOWN keeps the verdict at PASS. |
| Metadata-only | 28 | 10.3% | Registry/release identity work, not evidence for a local scanner rule. |
| Partial signal | 21 | 7.7% | Signals exist but no usable contextual path was recorded. |
| Unknown | 2 | 0.7% | No matching prior forensic record. |

The largest visible rule families are install-script and empty-information findings. A rule count is not an independent malware proof, and the local guarddog_score is a Sentinel-derived forensic proxy rather than a GuardDog-internal score. Rules are therefore used to formulate behavioral hypotheses, never to copy a rule or relabel a package.

## Semantic Compression and Candidate Engine

No new core primitive is approved today. The 342 gap compresses into four work streams rather than 342 package-specific fixes.

| Stream | Candidate | Exploration cases | What it reuses | Status |
| --- | --- | ---: | --- | --- |
| Evidence correlation | B5-CAND-001 | 71 | Existing capability chains, network, secret, execution evidence | Counterfactual required |
| Install-time specificity | B5-CAND-002 | 68 | Existing lifecycle and obfuscation context | Counterfactual required |
| Metadata intelligence | B5-CAND-003 | 22 | Registry/identity signals | Separate track |
| Zero-signal discovery | B5-CAND-004 | 25 | None selected | Behavior-first investigation |

The number of new primitives currently required is **zero approved**. At most two core primitives may emerge from the first two candidates, and only after a package-level counterfactual. Metadata is not allowed to contaminate the local core scanner.

All definitions are stored in scratch/benchmark/output/competitive-candidate-matrix.json.

## Counterfactual Before Code

The only measured candidates are pre-existing B5 controlled experiments on the canonical B4 population. All new B5/B6 candidates are explicitly marked NOT_MEASURED.

| Measured reference | Delta TP | Delta FP | Delta F1 | Delta FPR | TP/FP yield | Decision |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| C1 obfuscator rotation | +14 | +3 | +0.13 pp | +0.04 pp | 4.67 | Frozen reference |
| C2-C lifecycle obfuscation | +27 | +2 | +0.28 pp | +0.03 pp | 13.50 | Frozen reference |
| C1+C2-C | +41 | +5 | +0.40 pp | +0.07 pp | 8.20 | Frozen reference |
| C2-A lifecycle network egress | 0 | 0 | +0.00 pp | +0.00 pp | 0.00 | Rejected |

Before new production code, every hypothesis must create a complete candidate decision map over the canonical universe and calculate:

~~~text
TP, FP, FN, TN, precision, recall, F1, FPR, MCC
TP/FP yield, GuardDog-only recovery, Sentinel-only retention
outside-gap collateral, TP -> FN, BLOCK -> PASS, NO_ARTIFACT delta
runtime and memory deltas
~~~

No modeled or projected metric is a result. A candidate with no decision map is unranked and cannot be implemented.

## Promotion Gates and Decision Tree

Every candidate must satisfy all of the following on the frozen canonical experiment:

~~~text
Delta TP >= 5
Delta F1 > 0
Delta FPR <= +1.00 pp
TP -> FN = 0
BLOCK -> PASS = 0
NO_ARTIFACT delta = 0
determinism = 100%
GuardDog-only recovery > 0
~~~

| Result | Required action |
| --- | --- |
| Delta F1 > 0, Delta FPR <= 0.5 pp, yield >= 3 | Implement after validation passes. |
| Delta F1 > 0, Delta FPR <= 1.0 pp, yield >= 1.5 | Implement behind a feature flag. |
| Positive F1 but FPR over budget | Refine context; do not implement. |
| F1 not positive | Reject. |
| High gain but registry/metadata dependent | Separate metadata track. |
| No local evidence | Classify external intelligence or unknown; no speculative detector. |

## What Not To Build

- Lifecycle-only escalation: legitimate build, publish, and native-install workflows make it a false-positive risk.
- Generic network-import or environment-access detections: they are capabilities, not intent.
- A direct copy of GuardDog regexes or thresholds.
- Core-engine verdict changes driven solely by typosquatting, maintainer, or release metadata.
- A rule for empty-information without a separately observable behavior.
- A path or extension exclusion policy that can hide executable content.

The last point is not theoretical: GuardDog issue #665 documents how hardcoded directory and extension exclusions can hide identical payloads. Sentinel should test placement invariance, while verifying the comparator version rather than assuming the issue describes every GuardDog release. See [GuardDog issue #665](https://github.com/DataDog/guarddog/issues/665).

## Roadmap

| Phase | Objective | Candidate scope | Expected gain | Acceptance gate |
| --- | --- | --- | --- | --- |
| B5-Beta | Establish canonical B5 full-run result | Frozen B5-Alpha only | Not projected | Same policy, manifest, and hashes as B4; package reconciliation. |
| B5-Gamma | Test one evidence-correlation hypothesis | B5-CAND-001 | Not projected | All hard gates; no reserved-set access before hypothesis freeze. |
| B6 | Test lifecycle specificity or a proven detector gap | B5-CAND-002 or B5-CAND-004 | Not projected | Canonical benchmark, reserved split, independent blind corpus, red-team, placement invariance. |

Stop generating candidates when no measured candidate closes more than 1.0 pp of F1, when remaining work is external intelligence, when the FP budget is exceeded, or when cost exceeds measured competitive benefit.

## Generated Artifacts

- scratch/benchmark/output/competitive-342-taxonomy.json
- scratch/benchmark/output/competitive-342-clusters.json
- scratch/benchmark/output/competitive-candidate-matrix.json
- scratch/benchmark/output/competitive-counterfactual-ranking.json
- scratch/benchmark/output/competitive-stop-conditions.json

Regenerate them with:

~~~powershell
node scratch/benchmark/generate-competitive-optimization-artifacts.cjs
~~~

CURRENT POSITION

Sentinel:
F1 = 88.41%
FPR = 6.48%
Recall = 85.85%

GuardDog:
F1 = 91.92%
FPR = 3.39%
Recall = 88.76%

Gap:
Delta F1 = -3.51 pp
GuardDog-only = 342
Sentinel-only = 188

RECOMMENDED ATTACK

#1 Run B5-Alpha under canonical B4 policy and reconcile every package before any competitive claim.
#2 Freeze and simulate B5-CAND-001 on exploration, then validate it without touching the reserved set.
#3 Evaluate B5-CAND-002 only if it adds context beyond lifecycle alone and survives false-positive fixtures.

DO NOT BUILD

Lifecycle-only blocks, generic capability rules, copied GuardDog rules, metadata-driven core verdicts, or package-specific patches.

MINIMUM PATH TO #1

No minimum implementation path is known yet. A canonical full rerun plus a measured counterfactual that meets every hard gate is required before any claim or implementation order can be justified.

CONFIDENCE

MEDIUM

RESEARCH COMPLETE = YES
