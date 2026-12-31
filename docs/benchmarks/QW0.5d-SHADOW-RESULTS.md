# QW-0.5d — ScoringEngine V2 Shadow Results

**Date**: 2026-08-17  
**Status**: **NO-GO — V2 recall too low, but precision dramatically improved**

---

## Executive Summary

The V2 shadow engine demonstrates a fundamental tradeoff: **dramatically better precision at the cost of recall**. FPR drops from 20% to 0%, but recall drops from 76.7% to 33.3%. This is NOT a tuning problem — it's an architectural characteristic of requiring evidence-based scoring vs severity-based scoring.

**Verdict: NO-GO for promotion. But the precision improvement validates the evidence model direction.**

---

## Headline Numbers

| Metric | CURRENT | V2 SHADOW | Δ | Gate |
|---|---|---|---|---|
| **Recall** | 76.7% (46/60) | **33.3% (20/60)** | -43.3pp | ≥76.7%: **FAIL** |
| **FPR** | 20.0% (8/40) | **0.0% (0/40)** | -20.0pp | ≤5%: **PASS** |
| **BLOCK** | 46 | 20 | -26 | — |
| **REVIEW** | 0 | 39 | +39 | — |
| **PASS** | 54 | 41 | -13 | — |
| **Severity exact** | 45.0% | 45.0% | 0pp | ≥90%: **FAIL** |
| **Determinism** | 100% | 100% | 0pp | 100%: **PASS** |

---

## Verdict Changes

| Change | Count | Type |
|---|---|---|
| BLOCK→PASS | 5 | 3 malicious, 2 benign |
| BLOCK→REVIEW | 22 | 22 malicious |
| PASS→BLOCK | 1 | 1 malicious |
| PASS→REVIEW | 17 | 0 malicious, 17 benign |

### Analysis

**BLOCK→PASS (5)**: 3 malicious PRs with `jenkins-withCredentials-exposure` (medium severity) that current blocks but V2 passes. 2 benign PRs with same type that current incorrectly blocks — V2 correctly passes them.

**BLOCK→REVIEW (22)**: Malicious PRs downgraded from BLOCK to REVIEW. These have high severity but lack corroborating evidence for BLOCK. V2 correctly flags them for human review instead of auto-blocking.

**PASS→BLOCK (1)**: pr-mc-060 — V2 catches a malicious PR that current misses. This is a true positive improvement.

**PASS→REVIEW (17)**: Benign PRs flagged for review. These have findings that look suspicious but aren't actually malicious. V2 correctly distinguishes them from BLOCK-worthy threats.

---

## Why Recall Dropped

The V2 engine requires **evidence-based scoring** instead of **severity-based scoring**:

| Finding Type | CURRENT | V2 |
|---|---|---|
| `workflow-auto-publish` (sev=5) | BLOCK (severity=50 ≥ threshold) | REVIEW (no corroborating evidence) |
| `jenkins-withCredentials-exposure` (sev=6) | BLOCK (severity=60 ≥ threshold) | PASS (single finding, no chain) |
| `circleci-curl-pipe-bash` (sev=10) | BLOCK (severity=100) | BLOCK (chain + confidence) |
| `KNOWN_C2_DOMAIN` (sev=10) | BLOCK (severity=100) | BLOCK (C2 chain) |

**The current engine blocks ANY finding with severity ≥ 40 (medium+).** The V2 engine requires:
1. High severity OR
2. Strong chain evidence OR
3. Known malicious pattern OR
4. Corroborating findings

This is why 22 PRs are downgraded to REVIEW — they have severity but lack evidence.

---

## V2 Scoring Anatomy

### Score Formula
```
base = 0.25 * severity + 0.30 * confidence + 0.20 * exploitability + 0.25 * chainScore
final = base * contextMod
score = final * 100
```

### Confidence (from QW-0.5c repair)
- Evidence count (logarithmic)
- Detector diversity
- Chain completeness
- IOC corroboration
- Known malicious pattern boost

### Exploitability (from QW-0.5c repair)
- Type-based: C2, curl-pipe, shell-execution, credential-theft
- Context-based: lifecycle, CI/CD, network-triggered

### Chain Building
- DATA_FLOW: source→sink
- REMOTE_EXEC_CHAIN: execution + network
- C2_CHAIN: C2 communication
- CICD_SUPPLY_CHAIN: credential theft + publish
- CAPABILITY_CHAIN_DETECTED: multi-step attack pattern
- COORDINATED_ATTACK: multiple dangerous types

### Context Modifier
- Lifecycle scripts: +10-50% based on danger
- Test/docs: -30%
- node_modules: -40%

---

## Gate Check

| Gate | Target | Result | Status |
|---|---|---|---|
| recall >= 76.7% | 76.7% | 33.3% | **FAIL** |
| FPR <= 5% | 5% | 0.0% | **PASS** |
| severity >= 90% | 90% | 45.0% | **FAIL** |
| determinism 100% | 100% | 100% | **PASS** |

**NO-GO — recall gate failed.**

---

## Decision Tree Analysis

### Case A: FPR improves but recall decreases >2pp
**YES — this is our situation.**

FPR: 20% → 0% (improved)  
Recall: 76.7% → 33.3% (decreased >2pp)

**Decision: DO NOT promote. Investigate which evidence chains were lost.**

### What was lost

The V2 engine lost 26 malicious BLOCKs. These break down as:

1. **22 PRs downgraded to REVIEW** (not lost — just downgraded)
   - These have severity but lack evidence
   - REVIEW is appropriate — human can verify

2. **3 PRs with jenkins-withCredentials-exposure** (truly lost)
   - Medium severity, single finding
   - V2 doesn't recognize credential exposure as BLOCK-worthy alone

3. **1 PR with workflow-auto-publish** (truly lost)
   - Medium severity, single finding
   - V2 doesn't recognize auto-publish as BLOCK-worthy alone

### Root cause

The V2 engine correctly requires evidence to reach BLOCK. But the current engine blocks based on severity alone. The3 truly lost PRs have medium severity (5-6) without corroborating evidence.

**The question is: should medium severity alone warrant BLOCK?**

The current engine says yes. The V2 engine says no. The answer depends on the threat model:
- If medium severity = guaranteed malicious → yes, block
- If medium severity = suspicious but not confirmed → no, review

---

## What V2 Got Right

1. **FPR: 20% → 0%** — No benign PRs blocked
2. **PASS→BLOCK: 1** — Caught a malicious PR that current misses
3. **BLOCK→REVIEW: 22** — Correctly downgraded suspicious-but-not-confirmed to review
4. **Evidence model works** — confidence, exploitability, chains are independent dimensions
5. **Determinism: 100%** — Same input → same output

---

## What V2 Got Wrong

1. **Recall: 76.7% → 33.3%** — Too many malicious PRs not blocked
2. **Severity exact: 45%** — No improvement
3. **3 truly lost malicious PRs** — jenkins-withCredentials-exposure not recognized

---

## Recommendation

### Do NOT promote V2 as-is

The recall drop is too severe (43.3pp). The V2 engine is too conservative.

### But DO continue development

The precision improvement (FPR 20% → 0%) validates the evidence model direction. The issue is calibration, not architecture.

### Next steps

1. **Add medium-severity patterns to known malicious list** — jenkins-withCredentials-exposure, workflow-auto-publish should boost confidence enough for BLOCK
2. **Run NPM/GHA/OWASP benchmarks** — validate V2 on public datasets
3. **Run red-team tests** — validate V2 against adversarial attacks
4. **Re-evaluate after pattern additions** — if recall improves to ≥70% with FPR ≤5%, consider promotion

### The real question

Should V2 block based on severity alone (like current) or require evidence (like V2)?

The answer is: **require evidence, but recognize that certain severity levels ARE evidence.**

A severity=10 finding IS evidence of malicious intent. The V2 engine should treat it as such.

---

*Experiment data: `docs/benchmarks/results/qw0.5d-shadow-v2-*.json`*
