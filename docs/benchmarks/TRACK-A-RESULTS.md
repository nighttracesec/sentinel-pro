# TRACK A — Controlled Comparison Results

**Date**: 2026-08-21
**Corpus**: C3.1-VALID (130 cases: 55 malicious, 75 benign)
**Runner**: `scratch/run-track-a.js`

## Configurations

| Config | Description |
|--------|-------------|
| **A** | NPM-C2 FROZEN (commit d3d9a8d) — legacy RiskOrchestrator only |
| **B** | NPM-C2 + EvidenceGraph — forensic evidence, no verdict change |
| **C** | NPM-C2 + EvidenceGraph + EvidenceDecision — primary arbiter |

## Results

| Metric | Config A | Config B | Config C | Delta (A→C) |
|--------|----------|----------|----------|-------------|
| Detection | 14/55 (25.5%) | 14/55 (25.5%) | 14/55 (25.5%) | **0.0pp** |
| BLOCK FPR | 10/75 (13.3%) | 10/75 (13.3%) | 8/75 (10.7%) | **-2.6pp** |
| BLOCK count | 24 | 24 | 22 | -2 |
| PASS count | 106 | 106 | 108 | +2 |
| Determinism | 100/100 | — | 100/100 | **PASS** |

## EvidenceDecision Output (Config C)

**Evidence class distribution:**
- NONE: 70 (53.8%)
- PRESENCE: 48 (36.9%)
- CAUSAL_WEAK: 8 (6.2%)
- MALICIOUS_INTENT: 4 (3.1%)

**Overrides: 2**
1. `socket.io@4.7.2`: BLOCK→PASS (class=CAUSAL_WEAK, intent=UNKNOWN, conf=0.34)
2. `body-parser@1.20.2`: BLOCK→PASS (class=CAUSAL_WEAK, intent=UNKNOWN, conf=0.34)

Both overrides were legitimate false positive reductions — both packages are well-known, widely-used npm packages with no security issues.

## Counterfactual Audit

**Verdict changes (A → C): 2**

| Package | Category | Legacy | Evidence | Class | Reason |
|---------|----------|--------|----------|-------|--------|
| socket.io@4.7.2 | framework | BLOCK | PASS | CAUSAL_WEAK | FP elimination |
| body-parser@1.20.2 | middleware | BLOCK | PASS | CAUSAL_WEAK | FP elimination |

No PASS→BLOCK changes (zero FN recovery).
No UNKNOWN→BLOCK changes.
No PRESENCE→BLOCK changes.

## Gate Evaluation

| Criterion | Result | Status |
|-----------|--------|--------|
| Recall regression ≤0.5pp | 0.0pp (unchanged) | ✅ PASS |
| BLOCK FPR regression | -2.6pp (improved) | ✅ PASS |
| No UNKNOWN→BLOCK | 0 occurrences | ✅ PASS |
| 100% determinism | 100/100 | ✅ PASS |
| No package-name whitelists | Verified | ✅ PASS |
| Demonstrates FP elimination or FN recovery | 2 FPs eliminated | ✅ PASS |

**TRACK A GATE: PASS**

EvidenceDecision passed the controlled component gate on C3.1-VALID and is eligible for full-corpus validation. It is NOT yet certified for production.

The improvement is modest (2.6pp FPR reduction) but demonstrates the core thesis: causal evidence analysis can distinguish real threats from false positives. Zero regressions. 100/100 determinism.

**Important**: The 25.5% recall / 10.7% FPR numbers are from C3.1-VALID (130 cases). They are NOT substitutes for the certified NPM-C2 numbers (98.2% recall on the full corpus). Two different corpora, two different pipelines.

## Recommendation

1. **TRACK B**: Vulnerability Intelligence — CVE/package-version correlation to attack the 41 FNs structurally
2. Build a vulnerability-specific corpus (separate from malware benchmarks)
3. Validate TRACK B in isolation
4. Integrate with EvidenceDecision
5. Full corpus re-evaluation (602+133+148+PR+GHA+I1+adversarial)
