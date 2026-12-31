# B3 — Metric Definition

## Status: DRAFT — Formal metric definitions for Sentinel evaluation.

---

## 1. Rule Zero

**No metric may be reported as simply "recall" without defining exactly what constitutes a detection.**

All reporting MUST use the separated metrics below. Comparing a `BLOCK recall` of 14.5% with a `BLOCK+REVIEW recall` of 97.2% is methodologically invalid.

---

## 2. Malicious Detection Metrics

Given corpus with M malicious packages:

### BLOCK_RECALL

```
BLOCK_RECALL = malicious packages with verdict BLOCK / M
```

Measures: packages where the system would block installation/merge.

### REVIEW_RECALL

```
REVIEW_RECALL = malicious packages with verdict REVIEW / M
```

Measures: packages flagged for human review. Not blocked, but detected.

### INTERVENTION_RECALL

```
INTERVENTION_RECALL = malicious packages with verdict BLOCK or REVIEW / M
```

Measures: total detection rate. System flagged the package somehow.

### FN_RATE

```
FN_RATE = malicious packages with verdict PASS / M
```

Measures: packages that would pass silently. These are misses.

### Relationship

```
BLOCK_RECALL + REVIEW_RECALL + FN_RATE = 1.0
INTERVENTION_RECALL = BLOCK_RECALL + REVIEW_RECALL
FN_RATE = 1.0 - INTERVENTION_RECALL
```

---

## 3. Benign False Positive Metrics

Given corpus with B benign packages:

### BLOCK_FPR

```
BLOCK_FPR = benign packages with verdict BLOCK / B
```

Measures: packages that would be incorrectly blocked. Highest cost — blocks legitimate use.

### REVIEW_FPR

```
REVIEW_FPR = benign packages with verdict REVIEW / B
```

Measures: packages flagged for review but not blocked. Lower cost — analyst workload.

### TOTAL_FPR

```
TOTAL_FPR = benign packages with verdict BLOCK or REVIEW / B
```

Measures: total false alarm rate.

---

## 4. Verdict Transition Metrics (Counterfactual)

When comparing config A vs config C:

### TRUE_POSITIVE_NEW

Malicious package: PASS(A) → REVIEW/BLOCK(C). Correct new detection.

### TRUE_NEGATIVE_CORRECTED

Benign package: BLOCK(A) → REVIEW/PASS(C). Correct false-positive reduction.

### FALSE_NEGATIVE_REGRESSION

Malicious package: REVIEW/BLOCK(A) → PASS(C). Correct detection lost. **Hard gate: must be 0.**

### FALSE_POSITIVE_NEW

Benign package: PASS(A) → REVIEW/BLOCK(C). New false alarm. **Hard gate: must be 0.**

### BENIGN_VERDICT_CHANGE

Benign package: verdict changed but both are non-BLOCK. Operational impact — analyst workload.

---

## 5. Operational Metrics

### ANALYST_REVIEW_BURDEN

```
ANALYST_REVIEW_BURDEN = (malicious REVIEW + benign REVIEW) / total
```

Measures: fraction of all packages that require human review.

### VULN_ONLY_REVIEWS

```
VULN_ONLY_REVIEWS = packages with REVIEW verdict where only VulnIntel evidence exists
```

Measures: reviews triggered solely by CVE presence (no behavioral evidence).

### BEHAVIORAL_ONLY_REVIEWS

```
BEHAVIORAL_ONLY_REVIEWS = packages with REVIEW verdict where only capability/evidence exists
```

Measures: reviews triggered solely by behavioral analysis.

### COMBINED_EVIDENCE

```
COMBINED_EVIDENCE = packages with REVIEW/BLOCK where multiple evidence channels agree
```

Measures: packages with converging evidence from multiple sources.

---

## 6. Invariant Metrics

| Invariant | Definition | Gate |
|-----------|-----------|------|
| UNKNOWN→BLOCK | Packages with UNKNOWN reachability and BLOCK verdict | 0 |
| NOT_REACHABLE→BLOCK | Packages with NOT_REACHABLE and BLOCK verdict | 0 |
| BLOCK→PASS (legacy) | Packages where legacy BLOCK became PASS without exculpatory | 0 |
| VulnIntel→PASS | Packages with VulnIntel findings and PASS verdict when REVIEW/BLOCK expected | 0 |
| Determinism | Identical inputs produce identical outputs | 100% |
| Provenance coverage | BLOCK verdicts with machine-readable provenance | 100% |

---

## 7. Scoring Gate Table

| Metric | Gate | Type |
|--------|------|------|
| BLOCK_RECALL | >= target | Required |
| INTERVENTION_RECALL | >= target | Required |
| FN_RATE | <= target | Required |
| BLOCK_FPR | <= 2% | Hard gate |
| REVIEW_FPR | <= defined target | Soft gate |
| FALSE_NEGATIVE_REGRESSION | 0 | Hard gate |
| FALSE_POSITIVE_NEW | 0 | Hard gate |
| UNKNOWN→BLOCK | 0 | Hard gate |
| NOT_REACHABLE→BLOCK | 0 | Hard gate |
| Determinism | 100% | Hard gate |
| Provenance coverage | 100% | Hard gate |

---

## 8. Configuration Matrix

The metric runner MUST report results for these configurations:

| Config | Components | Purpose |
|--------|-----------|---------|
| Baseline | RiskOrchestrator only | What RO alone produces |
| +VulnIntel | RO + VulnIntel | CVE/GHSA contribution |
| +EvidenceGraph | RO + VulnIntel + EvidenceGraph | Causal evidence contribution |
| +EvidenceDecision | RO + VulnIntel + EvidenceGraph + ED | Full pipeline |

This allows measuring the marginal contribution of each component.

---

## 9. Anti-Patterns (Forbidden)

1. **"recall" without BLOCK/REVIEW separation** — ambiguous
2. **"accuracy" on imbalanced corpus** — misleading
3. **"FPR" counting only BLOCK** — ignores REVIEW burden
4. **"detection rate" mixing BLOCK and REVIEW** — different costs
5. **Comparing metrics across different metric definitions** — invalid
6. **"seems better" without counterfactual** — not evidence
7. **"tests pass" as quality claim** — tests define requirements, not quality
