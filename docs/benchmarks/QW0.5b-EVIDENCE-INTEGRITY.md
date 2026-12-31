# QW-0.5b — Evidence Integrity Audit

**Date**: 2026-08-17  
**Status**: **GATE NOT PASSED — DO NOT DESIGN SCORINGENGINE V2**

---

## Executive Summary

The enrichment works mechanically (QW-0.5), but the Evidence Integrity Audit reveals **5 structural problems** that must be fixed BEFORE designing V2. Building V2 on this foundation would encode the same flaws with fancier names.

### Verdict

| Gate | Result | Status |
|---|---|---|
| Evidence Independence | **PARTIAL** — confidence 98%, chainTags 48% | WARNING |
| Circularity | **SEVERE** — confidence removal = 0 pts impact | BLOCK |
| Shuffle | **DOMINATED** — filename = -23.8 pts, type = 0 | BLOCK |
| Adversarial | **4/6 passed** — 2 false cases | BLOCK |
| Double-count rate | **57.1%** (target <5%) | BLOCK |

**No field is truly independent. The scoring formula is decorative, not functional.**

---

## 1. FIELD INDEPENDENCE AUDIT

| Field | Independent of severity | Independent of detector | Verdict |
|---|---|---|---|
| confidence | 98.0% (201/205) | 98.0% | **MISLEADING** — see §2 |
| chainTags | N/A | 48.3% (99/205) | **DEPENDENT** — half are just type name |
| exploitability | 98.0% (201/205) | 98.0% | **MISLEADING** — see §2 |
| provenance | external param | external param | **NOT DERIVED** — always DIFF_NEW in benchmark |
| isNewInDiff | external param | external param | **NOT DERIVED** — always true in benchmark |

### Why "98% independent" is misleading

The audit says confidence is 98% independent of severity. But the circularity test says removing confidence has **0.0 pts impact** on score. Why?

**Because ScoringEngine IGNORES the enrichment's confidence field.**

```js
// scoring_engine.js:28-32
const confidence = BayesianEngine.calculatePosterior([f], {
    isHardNegative, isNewFile: f.isNewInDiff, isRootUtility: ...
});
```

The engine recalculates confidence from scratch using `BayesianEngine.calculatePosterior()`. The enrichment's `confidence: 0.85` is never read. The BayesianEngine gets `[f]` with ONE finding, calculates:

```
prior = -6.9 (P(malicious) ~ 0.001)
+ evidence weight for f.intent = +7.0 (EXECUTION)
+ killchain bonus = 0 (only 1 family)
= total logit = 0.1
= probability = 1/(1+exp(-0.1/1.25)) = 0.52
```

So confidence is always ~0.52 regardless of what the enrichment sets. **The enrichment's confidence field is decorative.**

---

## 2. CIRCULARITY TEST

Average score impact when removing each field:

| Field | Impact | Verdict |
|---|---|---|
| severity | **-7.3 pts** | DOMINANT — most of the score |
| type | -0.2 pts | DECORATIVE — no effect |
| confidence | **0.0 pts** | DEAD — engine ignores it |
| chainTags | -0.2 pts | DECORATIVE — negligible |
| provenance | -2.2 pts | MINOR |
| exploitability | **-4.0 pts** | MODERATE |

### The scoring formula in practice

```
base = 0.20 * severity + 0.35 * confidence + 0.15 * exploitability + ...
```

But:
- `severity` = actual riskLevel / 10 (the ONLY real signal)
- `confidence` = BayesianEngine recalculated = ~0.52 (constant)
- `exploitability` = enrichment field (but same derivation as severity)

So the formula collapses to:
```
base ≈ 0.20 * sev + 0.35 * 0.52 + 0.15 * f(sev)
base ≈ 0.20 * sev + 0.182 + 0.15 * f(sev)
base ≈ 0.35 * sev + 0.182
```

**The score is essentially `0.35 * severity + constant`.** Everything else is noise.

---

## 3. SHUFFLE TEST

Average score delta when shuffling each field:

| Field | Delta | Verdict |
|---|---|---|
| severity | -11.7 pts | STRONG signal |
| type | **0.0 pts** | ZERO effect |
| filename | **-23.8 pts** | DOMINANT — file path context |
| provenance | -2.2 pts | WEAK |

### filename dominance

Shuffling `src/malware.js` → `docs/example.js` changes score by **-23.8 pts**. This is because:

1. `getContextWeight('docs/example.js')` returns 0.5 (docs path)
2. `benignityDiscountScore('DIFF_NEW', 'docs/example.js')` adds 0.55 discount

Two functions (`contextWeight` + `benignityDiscount`) account for more scoring impact than ALL enrichment fields combined.

### type irrelevance

Shuffling `CAPABILITY_CHAIN` → `SEMANTIC_SECRET_ACCESS` changes score by **0.0 pts**. Type feeds into `chainTags` (which gives 0.2 pts) and `intent` (which the BayesianEngine uses for evidence weight, but with a single finding it's constant).

---

## 4. ADVERSARIAL MISLABELING TEST

| Case | Score | Verdict | Expected | Result |
|---|---|---|---|---|
| A: High sev + weak evidence | 26.2 | PASS | No block | **PASS** |
| B: Med sev + strong chain | 71.7 | REVIEW | Elevate | **PASS** |
| C: Dangerous cap + benign | 41.7 | PASS | No block | **PASS** |
| D: 3 correlated signals | 79.8 | REVIEW | BLOCK | **FAIL** (0.2 pts short) |
| E: Lifecycle + dangerous cmd | 100.0 | BLOCK | Block | **PASS** |
| F: Benign postinstall | 87.1 | BLOCK | No block | **FAIL** (false positive) |

### Case D analysis

Score = 79.8. BLOCK threshold = 80.0. **0.2 pts short.**

The chain bonus for EXECUTION + EXFILTRATION is only 0.15. The intent weight for EXFILTRATION is 1.5. But with a single finding, the BayesianEngine only adds one evidence weight, and the killchain bonus is 0.

**The model can't distinguish "3 correlated signals" from "1 signal" because it processes findings individually.**

### Case F analysis

Score = 87.1. This is a benign `npm rebuild` in package.json postinstall.

Why so high:
- severity = 5 (SUSPICIOUS)
- intent = SUPPLY_CHAIN_TAMPERING
- lifecycle multiplier = 2.7x
- file = package.json (contextWeight = 2.0!)

The lifecycle multiplier + package.json context boost a benign finding to BLOCK. **The model has no way to distinguish "dangerous lifecycle command" from "benign lifecycle command" because it doesn't analyze the command content.**

---

## 5. DOUBLE-COUNT RATE

| Metric | Value |
|---|---|
| Total findings | 205 |
| Double-counted | 117 |
| Rate | **57.1%** (target <5%) |

### How severity feeds 3 dimensions simultaneously

For a finding with `riskLevel = 10`:

1. **severity**: `10 / 10 = 1.0` → contributes `0.20 * 1.0 = 0.20`
2. **confidence**: BayesianEngine uses `f.intent` → but severity influences whether the engine considers it important (indirectly through evidence weights)
3. **exploitability**: `deriveExploitability({ riskLevel: 10 }) = 0.85` → contributes `0.15 * 0.85 = 0.1275`

**The same `riskLevel = 10` signal counts as:**
- 0.20 (severity)
- ~0.18 (confidence, via BayesianEngine's constant ~0.52)
- 0.1275 (exploitability)

Total: **0.5075 out of 1.0 base** — same signal, 3 names.

---

## 6. PROBLEM SUMMARY

### Problem 1: Confidence is dead code

The enrichment sets `confidence: 0.85`, but ScoringEngine ignores it and recalculates via BayesianEngine. With single findings, BayesianEngine returns ~0.52 always. The enrichment's confidence field has **zero effect** on scoring.

### Problem 2: chainTags are decorative

Removing chainTags changes score by 0.2 pts. The `chainBonusScore` function only gives bonus when EXECUTION + EXFILTRATION appear together, which is rare. Most chainTags contribute nothing.

### Problem 3: type/name don't feed into scoring

Changing type from `CAPABILITY_CHAIN` to `SEMANTIC_SECRET_ACCESS` changes score by 0.0 pts. The type field is consumed by BayesianEngine (for evidence weight lookup) but with single findings, the result is constant.

### Problem 4: filename dominates everything

File path context (`contextWeight` + `benignityDiscount`) accounts for -23.8 pts when shuffled. This is more than severity (-11.7 pts). The model is primarily a "file path classifier", not a "code behavior analyzer".

### Problem 5: 57% double-count rate

Severity feeds into 3 scoring dimensions simultaneously. Same signal, 3 names. Target was <5%.

---

## 7. WHAT MUST CHANGE BEFORE V2

### Mandatory fixes

1. **Remove dead confidence from enrichment** — either make BayesianEngine accept pre-computed confidence, or stop enriching it. Dead code creates false confidence in the system.

2. **Chain tags must feed into scoring** — currently `chainBonusScore` gives 0.2 max. Either increase the bonus or restructure how chains influence the score.

3. **Intent/type must affect scoring** — currently 0.0 pts impact. The BayesianEngine should receive ALL findings in a file (not one-at-a-time) so killchain bonus works.

4. **File path context must not dominate** — either reduce contextWeight/benignityDiscount impact, or accept that file path is the primary signal (which means the model is a file classifier, not a behavior analyzer).

5. **Double-count must be eliminated** — severity, confidence, and exploitability must be independent dimensions. Currently severity → confidence (via BayesianEngine constant) and severity → exploitability (via derivation).

### For V2 design

- **Confidence**: must come from evidence quality (number of independent signals, chain completeness), NOT from severity
- **Exploitability**: must come from code analysis (is the dangerous capability actually reachable?), NOT from severity
- **Chain tags**: must come from capability graph (source → transform → sink), NOT from alert type name
- **Provenance**: must come from diff analysis (new file, modified file, generated file), NOT from external params
- **Severity**: must be the ONLY input for "how dangerous is this behavior" — not duplicated across 3 fields

---

## 8. RECOMMENDATION

**Do NOT design ScoringEngine V2 yet.**

The enrichment proved the plumbing works. But the Evidence Integrity Audit reveals that:

1. The scoring formula is decorative (confidence = constant, type = 0 impact)
2. File path context dominates (more than severity)
3. 57% of the score is double-counted
4. The model can't distinguish benign from malicious lifecycle commands
5. The model processes findings one-at-a-time (no killchain)

**Next step**: Fix the 5 mandatory issues above. Then re-run QW-0.5b. Only if double-count <5% and all adversarial cases pass, proceed to V2 design.

---

*Experiment data: `docs/benchmarks/results/qw0.5b-evidence-integrity-2026-08-17T01-19-19-111Z.json`*
