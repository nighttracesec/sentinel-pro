# QW-0.5 — Enriched Findings Differential Results

**Date**: 2026-08-17  
**Experiment**: Same PRs, three scoring paths (stub / ScoringEngine raw / ScoringEngine enriched)  
**Status**: **ENRICHMENT WORKS MECHANICALLY BUT SCORES STILL TOO LOW**

---

## 1. Mechanism Activation (the good news)

| Mechanism | Raw | Enriched | Δ |
|---|---|---|---|
| bayesianConfidence | 2.0% (4/205) | **45.9%** (94/205) | **+43.9pp** |
| provenanceWeight | 0.0% (0/205) | **100.0%** (205/205) | **+100pp** |
| chainBonus | 0.0% (0/205) | **48.3%** (99/205) | **+48.3pp** |
| intentMatrix | 82.0% (168/205) | 82.0% (168/205) | 0 |
| contextWeight | 0.0% | 0.0% | 0 |
| benignityDiscount | 0.0% | 0.0% | 0 |
| hardNegative | 0.0% | 0.0% | 0 |
| lifecycleEscalation | 0.0% | 0.0% | 0 |

**The enrichment successfully activates 3 additional mechanisms that were previously dead.**

---

## 2. Verdict Comparison

| Metric | Path A (stub) | Path B (raw) | Path C (enriched) | Δ B→C |
|---|---|---|---|---|
| **Recall** | 63.3% | 0.0% | **6.7%** | +6.7pp |
| **FPR** | 20.0% | 0.0% | **0.0%** | 0 |
| **BLOCKs** | 46 | 0 | **4** | +4 |
| **REVIEWs** | 0 (no tier) | 56 | **60** | +4 |
| **PASSs** | 54 | 44 | **36** | -8 |
| **Severity exact** | 45.0% | 25.0% | **36.7%** | +11.7pp |

---

## 3. Score Distribution

| Path | Avg Score | Median |
|---|---|---|
| A (stub) | 60.8 | 80 |
| B (raw) | 41.4 | 59 |
| C (enriched) | **44.6** | **60** |

Enrichment raises average score by **+3.2 points** (41.4 → 44.6). Not enough.

---

## 4. Why Scores Are Still Too Low

The enrichment activates mechanisms, but the ScoringEngine's formula is inherently conservative:

### 4a. Severity division by 10

```js
const severity = (f.riskLevel || f.severity || ...) / 10;
```

A finding with `riskLevel: 10` becomes `severity: 1.0` in the formula. The base calculation:

```js
base = 0.20 * severity + 0.35 * confidence + 0.15 * exploitability + ...
```

Maximum possible base (all factors at 1.0):
```
base = 0.20 + 0.35 + 0.15 + 0.10 + 0.15 + 0.05 = 1.0
```

But then it's multiplied by `contextWeight` (0.7 default) and `intentCfg.weight` (1.0-1.5):
```
adjusted = 1.0 * 0.7 * 1.5 = 1.05 → capped at 1.0
```

Score = 1.0 × 100 = 100. But this requires ALL factors at maximum, which never happens.

### 4b. Bayesian prior is very low

```js
contextualPrior: -6.9  // P(malicious) ~ 0.001
```

Even with strong signals, the posterior starts from near-zero. The evidence weights need to overcome this deep prior.

### 4c. Exponential dampening in calculateGlobalScore

```js
const dampenedRisk = 1 - Math.exp(-lambda * globalRaw);
```

With `lambda = 2.5` (PR mode) and `globalRaw = 0.7`:
```
dampenedRisk = 1 - exp(-2.5 * 0.7) = 1 - exp(-1.75) = 1 - 0.174 = 0.826
```

Score = 82.6 → BLOCK. But `globalRaw` is typically much lower because `fileRisks` are low.

### 4d. The core problem

The ScoringEngine was designed for a world where findings have:
- High confidence (0.85+)
- Strong chain bonuses (EXECUTION + EXFILTRATION)
- Provenance context (DIFF_NEW vs HISTORICAL)
- File path context (lifecycle scripts get 2.7x multiplier)

Without these, scores land in the 50-70 range (REVIEW territory), never reaching 80 (BLOCK).

---

## 5. What Would Need to Change

### Option A: Lower BLOCK threshold

Change `score100 >= 80` to `score100 >= 65`. This would:
- Increase BLOCKs from 4 to ~40
- But also increase FPR (benign PRs at 56-71 would become BLOCKs)

### Option B: Boost severity handling

Don't divide by 10. Use raw severity in the formula. This would:
- Double scores for high-severity findings
- But may break the weighting balance

### Option C: Reduce Bayesian prior

Change `-6.9` to `-3.0`. This would:
- Make the engine more sensitive to evidence
- But may increase FPR

### Option D: Add lifecycle script multiplier for all findings

The ScoringEngine already has `adjusted *= 2.7` for lifecycle scripts. Extending this to all supply-chain-relevant files would:
- Boost scores for package.json, lockfiles, etc.
- But may be too aggressive

### Option E: Design ScoringEngine v2

Take useful pieces from the old model (chain bonus, provenance, context weight) but redesign the formula from scratch with the current finding format in mind.

---

## 6. Recommendation

**Do NOT force the old ScoringEngine to work.** The enrichment proves the concept (mechanisms activate), but the scoring formula needs redesign.

**Next steps:**
1. **Keep enrichment** — it's working and backwards-compatible
2. **Design ScoringEngine v2** — new formula calibrated for current finding format
3. **Run QW-0.5b** — shadow scoring with v2, compare against stub
4. **Only promote if gates are met** (recall ≥ current, FPR ≤ 5%, determinism 100%)

---

*Experiment data: `docs/benchmarks/results/qw0.5-differential-2026-08-17T01-01-45-579Z.json`*
