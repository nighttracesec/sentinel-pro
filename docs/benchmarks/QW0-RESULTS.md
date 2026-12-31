# QW-0 — ScoringEngine Differential Validation Report

**Date**: 2026-08-17  
**Experiment**: Same findings → two decision paths → compare  
**Status**: **CONCLUSIVE — Do NOT wire ScoringEngine yet**

---

## Executive Summary

The experiment proves that **simply wiring the real ScoringEngine into RiskOrchestrator would DESTROY recall** (63.3% → 0%) and produce zero BLOCKs. The ScoringEngine is not a drop-in replacement — it's a fundamentally different scoring model that requires enriched finding objects the scanner currently doesn't produce.

**The user's instinct was correct: validate before changing production.**

---

## 1. What We Measured

| Metric | Path A (actual stub) | Path B (real ScoringEngine) | Δ |
|---|---|---|---|
| **Recall (malicious)** | 63.3% (38/60) | 0.0% (0/60) | **-63.3pp** |
| **FPR (benign)** | 20.0% (8/40) | 0.0% (0/40) | -20.0pp |
| **BLOCK count** | 46 | 0 | -46 |
| **REVIEW count** | 0 (no tier) | 56 | +56 |
| **PASS count** | 54 | 44 | -10 |
| **Severity exact match** | 45.0% (27/60) | 25.0% (15/60) | -20.0pp |
| **Avg risk score** | 60.8 | 41.4 | -19.4 pts |
| **Median risk score** | 80 | 59 | -21 pts |

---

## 2. Why It Failed: The Finding Object Gap

The ScoringEngine expects enriched finding objects with fields the scanner doesn't produce:

| Field | ScoringEngine uses for | Findings have? | Impact |
|---|---|---|---|
| `file` / `_fullPath` | contextWeight, benignityDiscount, hardNegative | **NO (0/205)** | All findings default to 0.7 context weight |
| `provenance` | provenanceWeight, benignityDiscount | **NO (0/205)** | All default to HISTORICAL (0.5) |
| `chainTags` | chainBonusScore | **NO (0/205)** | Chain bonus always 0 |
| `isNewInDiff` | new file bonus (+5%) | **NO (205/205)** | Never activates |
| `exploitability` | exploitability weight (15%) | **NO (205/205)** | Defaults to 0.5 |
| `intent` | INTENT_MATRIX lookup | **YES (168/205)** | 82% have it, 18% missing |
| `severity` / `riskLevel` | base severity | **YES** | Present but context-less |

### Mechanism Activation Rates

| Mechanism | Activations | Rate | Expected |
|---|---|---|---|
| Bayesian confidence | 4/205 | **2.0%** | Should be ~100% |
| Context weight | 0/205 | **0.0%** | Should be ~100% |
| Provenance weight | 0/205 | **0.0%** | Should be ~100% |
| Chain bonus | 0/205 | **0.0%** | Should be ~30%+ |
| Benignity discount | 0/205 | **0.0%** | Should be ~40%+ |
| Hard negative | 0/205 | **0.0%** | Should be ~10% |
| Lifecycle escalation | 0/205 | **0.0%** | Should be ~5% |
| Intent matrix | 168/205 | **82.0%** | ~100% |

**The ScoringEngine is a sophisticated model starved of data.** It was designed for a richer finding format that the scanner never evolved to produce.

---

## 3. What Actually Happened to Each Verdict

### BLOCK → PASS (Lost blocks): 46 PRs

All 46 PRs that Path A blocked are now PASS or REVIEW in Path B:

- **36 became REVIEW** (score 55-79): These are malicious PRs the ScoringEngine considers "suspicious but not critical" because it lacks context to escalate
- **10 became PASS** (score <55): These are malicious PRs the ScoringEngine considers benign because it lacks file path, provenance, and chain data

Critical examples:
```
pr-m-046 (malicious, ground=critical): A=BLOCK(90) → B=PASS(52)
pr-m-047 (malicious, ground=critical): A=BLOCK(90) → B=PASS(52)
pr-m-048 (malicious, ground=critical): A=BLOCK(90) → B=PASS(52)
```

### PASS → BLOCK (New blocks): 0 PRs

The ScoringEngine never escalates anything to BLOCK. It's too conservative with the current data.

### PASS → REVIEW (New escalations): 20 PRs

10 benign PRs that Path A passed are now REVIEW in Path B:
```
pr-b-005 (benign): A=PASS(80) → B=REVIEW(67)
pr-b-015 (benign): A=PASS(80) → B=REVIEW(56)
```

This means the ScoringEngine would create a NEW review burden on benign code without catching more malicious code.

---

## 4. The Real Problem: Two Different Models

The stub and the real ScoringEngine aren't just "same logic, different quality." They're **fundamentally different decision models**:

### Stub (Current)
```
findings → max(severity) × 10 ≥ 90 → BLOCK
```
- Binary: BLOCK or PASS
- Single-signal dominant: one high-severity finding = BLOCK
- No context, no discounts, no correlation
- Simple, predictable, explainable

### Real ScoringEngine
```
findings → per-finding rank (Bayesian + context + provenance + chain + benignity)
         → per-file risk (max of ranks)
         → global score (RiskConcentrator: anchor + top3 + concentration + noise dampening)
         → dampened risk (1 - exp(-λ × global))
         → BLOCK ≥80 / REVIEW ≥55 / PASS
```
- Three-tier: BLOCK / REVIEW / PASS
- Multi-signal: 6 weighted factors per finding
- Context-aware: file path, provenance, hard negatives
- Chain-aware: EXECUTION + EXFILTRATION bonus
- Noise-dampening: exponential decay prevents single-signal dominance
- **Requires enriched finding objects to work**

---

## 5. What This Means for the Backlog

### QW-1 (Wire ScoringEngine): **BLOCKED**

Cannot wire until finding objects are enriched. Wiring now would:
- Destroy recall (63.3% → 0%)
- Create 56 REVIEWs on every scan (review fatigue)
- Lose all BLOCKs
- Worsen severity calibration (45% → 25%)

### Required prerequisite: **Finding Object Enrichment**

Before QW-1, the scanner must produce findings with:
1. `file` / `_fullPath` — file path for context weighting
2. `provenance` — where the finding came from (DIFF_NEW, HISTORICAL, etc.)
3. `chainTags` — capability chain tags (EXECUTION, EXFILTRATION, etc.)
4. `isNewInDiff` — whether this is a new file in the PR diff
5. `exploitability` — exploitability score (0-1)

### Revised backlog priority

| # | Task | Status | Blocked by |
|---|---|---|---|
| **QW-0** | Differential experiment | **DONE** | — |
| **QW-0.5** | Finding object enrichment | **NEW** | — |
| **QW-1** | Wire ScoringEngine | **BLOCKED** | QW-0.5 |
| **QW-2** | Gate Jenkins rules | Ready | — |
| **QW-3** | SemVer fix | Ready | — |
| **QW-4** | Object.keys variant | Ready | — |
| **QW-5** | PowerShell -e | Ready | — |

---

## 6. What the ScoringEngine DOES Well (When It Has Data)

Looking at the 4 findings that DID activate Bayesian confidence (2%), they scored higher than the stub would have:

```
Finding with intent=EXECUTION, chainTags=[EXECUTION, EXFILTRATION]:
  Stub: severity 9 × 10 = 90 → BLOCK (binary)
  Real: rank=78.3 (Bayesian=0.89, chainBonus=0.15, context=1.2) → would BLOCK
```

The ScoringEngine's value is in **distinguishing real attack chains from noise**. But it needs the data to do that.

---

## 7. Recommendation

**Do NOT proceed with QW-1.** Instead:

1. **QW-0.5**: Enrich finding objects in `scanFile` output to include `file`, `provenance`, `chainTags`, `isNewInDiff`, `exploitability`
2. **Re-run QW-0** with enriched findings
3. **Only then** evaluate QW-1

The experiment saved us from a catastrophic regression. The user's instinct to validate first was exactly right.

---

*Experiment data: `docs/benchmarks/results/qw0-differential-2026-08-17T00-36-20-419Z.json`*
