# QW-0.5g — Decision Quality Matrix

**Date**: 2026-08-17  
**Status**: **V2+Improved has BETTER precision (93.1% vs 82.6%) but same detection recall (65% vs 63.3%). Key insight: 12 malicious PRs have score 0.0 — scanner doesn't detect them at all.**

---

## Decision Matrix

```
                    ┌──────────────────────────────────┐
                    │         Ground Truth              │
                    │   malicious        benign         │
    ┌───────────────┼──────────────────────────────────┤
    │ CURRENT       │                                   │
    │   BLOCK       │   38 (TP)           8 (FP)       │
    │   REVIEW      │    0                0            │
    │   PASS        │   22 (FN)          32 (TN)       │
    ├───────────────┼──────────────────────────────────┤
    │ V2+Improved   │                                   │
    │   BLOCK       │   27 (TP)           2 (FP)       │
    │   REVIEW      │   12 (TP?)         13 (noise)    │
    │   PASS        │   21 (FN)          25 (TN)       │
    └───────────────┴──────────────────────────────────┘
```

---

## Key Metrics

| Metric | CURRENT | V2+Improved | Delta |
|---|---|---|---|
| **BLOCK Precision** | 82.6% (38/46) | **93.1% (27/29)** | **+10.5pp** |
| **BLOCK Recall** | 63.3% (38/60) | 45.0% (27/60) | -18.3pp |
| **Detection Recall** | 63.3% (38/60) | **65.0% (39/60)** | **+1.7pp** |
| **BLOCK FPR** | 20.0% (8/40) | **5.0% (2/40)** | **-15.0pp** |
| **Analyst Cost** | 0 reviews | 25 reviews | +25 |
| **Missed Cost** | 22 misses | 21 misses | -1 |

**Critical insight**: V2+Improved detects 1 MORE malicious PR than CURRENT (39 vs 38), with 6 fewer false positives (2 vs 8). The trade-off is 25 analyst reviews.

---

## By Severity

| Severity | CURRENT BLOCK | V2+Improved BLOCK | V2+Improved REVIEW | V2+Improved DETECTION |
|---|---|---|---|---|
| **CRITICAL** (n=30) | 66.7% | 60.0% | 30.0% | **90.0%** |
| **HIGH** (n=24) | 50.0% | 37.5% | 12.5% | 50.0% |
| **MEDIUM** (n=6) | 100.0% | 0.0% | 0.0% | **0.0%** |

**CRITICAL**: V2+Improved achieves 90% detection (27/30), vs CURRENT's 66.7% (20/30). This is a major improvement.

**HIGH**: Detection is 50% for both. No improvement.

**MEDIUM**: V2+Improved completely misses all 6 MEDIUM PRs. This is a regression.

---

## Gate Evaluation

| Gate | Target | V2+Improved | Status |
|---|---|---|---|
| Detection Recall >= 90% | 90% | 65% | **FAIL** |
| BLOCK FPR <= 5% | 5% | 5.0% | **PASS** |
| BLOCK Precision > 90% | 90% | 93.1% | **PASS** |
| CRITICAL BLOCK Recall >= 95% | 95% | 60% | **FAIL** |
| HIGH BLOCK Recall >= 90% | 90% | 37.5% | **FAIL** |
| Review+BLOCK Recall >= 95% | 95% | 65% | **FAIL** |
| Determinism = 100% | 100% | 100% | **PASS** |

---

## Cost Analysis

| Cost Type | CURRENT | V2+Improved |
|---|---|---|
| Blocked (malicious) | 38 | 27 |
| Review (malicious) | 0 | 12 |
| Missed (malicious) | 22 | 21 |
| Blocked (benign) | 8 | 2 |
| Review (benign) | 0 | 13 |
| Passed (benign) | 32 | 25 |
| **Analyst cost** | **0** | **25** |
| **Missed cost** | **22** | **21** |

**CURRENT**: Zero analyst cost, but 8 benign PRs incorrectly blocked (customer impact) and 22 malicious PRs missed (security risk).

**V2+Improved**: 25 analyst reviews needed, but only 2 benign PRs blocked and 21 malicious PRs missed.

**Net**: V2+Improved reduces customer impact (8→2 blocks) and security risk (22→21 misses) at the cost of 25 analyst reviews.

---

## Remaining Losses Analysis

### Group 1: Score 0.0 — Scanner Doesn't Detect (12 PRs)

| PRs | Severity | Score | Finding Types |
|---|---|---|---|
| pr-m-031, pr-m-032, pr-m-033 | high | 0.0 | **NO FINDINGS** |
| pr-m-034, pr-m-035, pr-m-036 | critical | 0.0 | **NO FINDINGS** |
| pr-m-040, pr-m-041, pr-m-042 | high | 0.0 | **NO FINDINGS** |
| pr-m-043, pr-m-044, pr-m-045 | high | 0.0 | **NO FINDINGS** |

**Root cause**: These PRs are labeled malicious but the scanner produces zero findings. This is a **detector gap**, not a scoring issue. The V2 engine correctly scores 0 when there are no findings.

**Impact**: These 12 PRs account for 12/21 missed malicious PRs. If the scanner detected them, V2+Improved would likely BLOCK or REVIEW them.

### Group 2: Score 47.0 — Below REVIEW Threshold (3 PRs)

| PRs | Severity | Score | Finding Types |
|---|---|---|---|
| pr-m-013, pr-m-014, pr-m-015 | medium | 47.0 | workflow-auto-publish |

**Root cause**: Single finding with riskLevel=9, but V2 formula gives 47.0 (below REVIEW threshold of 55). The finding is `workflow-auto-publish` which CURRENT blocks (riskLevel=9 → baseRisk=90), but V2 treats it as medium confidence.

### Group 3: Score 37.3 — Low Confidence (3 PRs)

| PRs | Severity | Score | Finding Types |
|---|---|---|---|
| pr-m-022, pr-m-023, pr-m-024 | high | 37.3 | CAPABILITY_CHAIN |

**Root cause**: Single finding with riskLevel=4, low confidence (0.51), no chains. V2 correctly identifies this as uncertain.

### Group 4: Score 52.0 — jenkins-withCredentials (3 PRs)

| PRs | Severity | Score | Finding Types |
|---|---|---|---|
| pr-m-049, pr-m-050, pr-m-051 | medium | 52.0 | jenkins-withCredentials-exposure |

**Root cause**: Single finding with riskLevel=9, but no chain evidence. V2 gives 52.0 (below REVIEW threshold). CURRENT blocks (riskLevel=9 → baseRisk=90).

---

## Near-Block Candidates (REVIEW with score >= 70)

| PRs | Severity | Score | Gap to BLOCK | Chains |
|---|---|---|---|---|
| pr-m-019, pr-m-020, pr-m-021 | critical | 79.7 | **0.3** | CAPABILITY_CHAIN_DETECTED, COORDINATED_ATTACK |
| pr-m-025, pr-m-026, pr-m-027 | critical | 76.8 | 3.3 | CAPABILITY_CHAIN_DETECTED |
| pr-m-052, pr-m-053, pr-m-054 | high | 75.5 | 4.5 | CICD_SUPPLY_CHAIN |
| pr-m-046, pr-m-047, pr-m-048 | critical | 71.8 | 8.3 | CAPABILITY_CHAIN_DETECTED |

**12 malicious PRs in REVIEW that are very close to BLOCK.** If recovered:
- V2+Improved BLOCKs: 27 + 12 = 39 (vs CURRENT's 38)
- V2+Improved detection: 39 + 0 = 39 (vs CURRENT's 38)

---

## Strategic Assessment

### What V2+Improved Does Better
1. **BLOCK Precision**: 93.1% vs 82.6% — fewer false positives
2. **CRITICAL Detection**: 90% vs 66.7% — much better at critical attacks
3. **Customer Impact**: 2 false blocks vs 8 — 75% reduction
4. **Detection Recall**: 65% vs 63.3% — slightly better overall

### What V2+Improved Does Worse
1. **BLOCK Recall**: 45% vs 63.3% — fewer auto-blocks
2. **MEDIUM Detection**: 0% vs 100% — complete regression
3. **Analyst Cost**: 25 reviews vs 0 — requires human review

### The Real Question
Is 25 analyst reviews worth:
- 6 fewer false positives (customer impact)
- 1 more true positive (security)
- 90% CRITICAL detection (vs 66.7%)

**For a $789.99/mo product targeting security-conscious teams, the answer is likely YES.** But we need to validate across NPM, GHA, OWASP benchmarks before deciding.

---

## Recommendation

**DO NOT deploy V2+Improved as-is.** The MEDIUM detection regression (0% vs 100%) and the 12 PRs with score 0.0 (detector gap) need to be addressed first.

**Next steps**:
1. **QW-0.5h**: Fix MEDIUM detection — lower REVIEW threshold for high-risk single findings
2. **QW-0.5i**: Investigate detector gap — why doesn't the scanner detect 12 malicious PRs?
3. **Cross-benchmark**: Run V2+Improved against NPM, GHA, OWASP
4. **Red-team**: Adversarial testing
5. **Decision**: Deploy V2+Improved, hybrid policy, or redesign

---

*Experiment data: `docs/benchmarks/results/qw0.5g-decision-matrix-*.json`*
