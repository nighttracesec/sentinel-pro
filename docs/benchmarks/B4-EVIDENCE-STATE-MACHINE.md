# B4 — Evidence State Machine

## Status: DRAFT — The contract connecting all B4 architecture documents.

**This document is the single source of truth for evidence states, transitions, verdict mapping, and forbidden behaviors. All other B4 documents must be consistent with this one.**

---

## 1. NONE vs UNKNOWN

These are NOT interchangeable.

### NONE

**Definition**: We analyzed the package and found no evidence of threat.

**Implication**: The package is clean as far as we can tell.

**Verdict**: PASS

**Provenance**: Analysis was performed. Absence of findings is itself a finding.

### UNKNOWN

**Definition**: We could not determine the threat level. Analysis was incomplete, inconclusive, or not possible.

**Implication**: We don't know. This is NOT the same as clean.

**Verdict**: REVIEW (never PASS, never BLOCK)

**Provenance**: The reason for uncertainty must be documented.

### Forbidden

```
UNKNOWN -> PASS    (forbidden: "don't know" != "clean")
UNKNOWN -> BLOCK   (forbidden: uncertainty never justifies blocking)
```

---

## 2. Evidence States

Seven states, ordered by increasing evidence strength:

```
UNKNOWN -> NONE -> PRESENCE -> WEAK -> CORRELATED -> CAUSAL -> CONFIRMED
```

| State | Definition | Analysis Done? | Evidence? | Confidence |
|-------|-----------|:--------------:|:---------:|:----------:|
| UNKNOWN | Could not determine | No / Incomplete | N/A | 0.0 |
| NONE | Analyzed, nothing found | Yes | No | N/A |
| PRESENCE | Capability exists, no flow | Yes | Weak | < 0.3 |
| WEAK | Single suspicious signal | Partial | Yes | 0.3-0.5 |
| CORRELATED | Multiple signals agree | Yes | Multiple | 0.5-0.7 |
| CAUSAL | Confirmed source-sink path | Yes | Strong | 0.7-0.9 |
| CONFIRMED | Multiple paths OR external verification | Yes | Verified | > 0.9 |

### Allowed Forward Transitions

```
UNKNOWN  -> NONE        (evidence obtained, nothing found)
NONE     -> PRESENCE    (capability detected)
PRESENCE -> WEAK        (single weak signal)
WEAK     -> CORRELATED  (additional independent signals)
CORRELATED -> CAUSAL    (confirmed causal path)
CAUSAL   -> CONFIRMED   (external confirmation)
```

### Allowed Reverse Transitions

```
PRESENCE -> NONE        (contradicting evidence)
WEAK     -> PRESENCE    (signal debunked)
CORRELATED -> WEAK      (one signal removed)
CAUSAL   -> CORRELATED  (path partially debunked)
```

### Forbidden Transitions

```
NONE -> PRESENCE        (absence does not become presence)
CAUSAL -> WEAK          (evidence does not degrade without contradiction)
CONFIRMED -> CAUSAL     (confirmation is irreversible)
UNKNOWN -> CONFIRMED    (cannot confirm without analysis)
```

---

## 3. Generic Verdict Mapping

| Evidence State | Verdict | Rationale |
|---------------|---------|-----------|
| NONE | PASS | Analyzed, clean |
| UNKNOWN | REVIEW | Insufficient data |
| PRESENCE | PASS | Capability exists, no threat context |
| WEAK | REVIEW | Single weak signal |
| CORRELATED | REVIEW | Multiple signals, no confirmed path |
| CAUSAL | BLOCK | Confirmed path |
| CONFIRMED | BLOCK | Verified threat |

This is the DEFAULT mapping. Threat-type exceptions override it (Section 4).

---

## 4. Threat-Type Exceptions

### 4.1 VULNERABILITY

CVE exists does NOT mean EXPLOITABLE.

```
VULNERABILITY + UNKNOWN reachability            -> REVIEW  (NEVER BLOCK)
VULNERABILITY + NOT_REACHABLE + severity < 7    -> PASS
VULNERABILITY + NOT_REACHABLE + severity >= 7   -> REVIEW
VULNERABILITY + REACHABLE + activation UNKNOWN  -> REVIEW
VULNERABILITY + REACHABLE + severity < 8        -> REVIEW
VULNERABILITY + REACHABLE + activation known + severity >= 8 -> BLOCK
```

BLOCK requires ALL of: REACHABLE + activation != UNKNOWN + severity >= 8.

### 4.2 THREAT_INTEL (known malicious package)

```
ThreatIntel + CONFIRMED external attribution -> BLOCK
ThreatIntel + WEAK attribution               -> REVIEW
```

External verification (npm advisory, security research) is strong evidence.

### 4.3 BEHAVIOR_ENGINE (new malicious behavior, no advisory)

```
BehaviorEngine + CAUSAL path     -> BLOCK
BehaviorEngine + CORRELATED      -> REVIEW
BehaviorEngine + PRESENCE        -> REVIEW  (NEVER BLOCK)
BehaviorEngine + WEAK            -> REVIEW
```

Capability presence alone never blocks. Must produce causal evidence.

### 4.4 IDENTITY

```
Identity + any state                          -> max REVIEW (NEVER BLOCK from identity alone)
Identity + CAUSAL path from BehaviorEngine    -> BLOCK (path blocks, not identity)
```

Name similarity, publisher anomaly are signals, not verdicts.

### 4.5 NATIVE

```
Native + PRESENCE                              -> REVIEW
Native + CORRELATED (suspicious imports)       -> REVIEW
Native + CAUSAL (confirmed malicious imports)  -> BLOCK
```

Binary presence is suspicious. Malicious imports require confirmation.

### 4.6 LIFECYCLE

```
Lifecycle script present                      -> REVIEW
Lifecycle + CAUSAL path (script->shell->exec)  -> BLOCK
Lifecycle + WEAK (no dangerous operations)     -> REVIEW
```

postinstall does not equal BLOCK. Operations matter.

---

## 5. Capability Graph Rule

```
CAPABILITY != THREAT
PRESENCE != MALICIOUS_INTENT
```

Therefore:

```
CapabilityGraph.PRESENCE + nothing else  -> PASS
CapabilityGraph.PRESENCE + WEAK threat   -> REVIEW
CapabilityGraph.PRESENCE + CAUSAL threat -> BLOCK (threat blocks, not capability)
```

A capability is a feature. A threat is a misuse. Independent axes.

---

## 6. Reachability States

| State | Definition | Requires |
|-------|-----------|----------|
| REACHABLE | Confirmed path entry to vulnerable code | Provenance required |
| NOT_REACHABLE | Confirmed path does NOT reach vulnerable code | Provenance required |
| UNKNOWN | Cannot determine | Reason required |

### Rules

```
REACHABLE + activation + severity >= 8 + VULNERABILITY -> BLOCK
REACHABLE + severity < 8 + VULNERABILITY              -> REVIEW
UNKNOWN + VULNERABILITY                                -> REVIEW (NEVER BLOCK)
NOT_REACHABLE + severity < 7 + VULNERABILITY           -> PASS
NOT_REACHABLE + severity >= 7 + VULNERABILITY          -> REVIEW
```

### Provenance

Every REACHABLE/NOT_REACHABLE MUST include:

```json
{
  "reachability": "REACHABLE",
  "entryFile": "index.js",
  "entrySymbol": "require('./utils')",
  "path": ["index.js:10", "utils.js:42"],
  "dependency": "vulnerable-pkg@1.0.0",
  "confidence": 0.91,
  "analysisMethod": "static-import-chain"
}
```

Without provenance, state defaults to UNKNOWN.

---

## 7. Activation States

| State | Definition | Impact |
|-------|-----------|--------|
| INSTALL | Runs during npm install | Higher lifecycle risk |
| RUNTIME | Runs when package used | Higher runtime risk |
| BOTH | Install + runtime | Highest risk |
| UNKNOWN | Cannot determine | Reduces confidence |

### Rules

```
REACHABLE + INSTALL + severity >= 8            -> BLOCK
REACHABLE + RUNTIME + severity >= 8            -> BLOCK
REACHABLE + UNKNOWN + severity >= 8            -> REVIEW
REACHABLE + UNKNOWN + severity >= 8 + CAUSAL   -> BLOCK (path overrides)
```

---

## 8. Conflict Resolution

### Rule 1: Highest evidence state wins across channels

### Rule 2: Absence is not exculpatory for legacy BLOCK

If legacyVerdict=BLOCK and new analysis finds nothing -> REVIEW (not PASS).

### Rule 3: Absence IS sufficient to prevent new BLOCK

If no channel produces evidence above WEAK -> no new BLOCK.

### Rule 4: Vulnerability requires reachability for BLOCK

VulnIntel alone (even CONFIRMED CVE) -> REVIEW. Needs REACHABLE + activation.

### Rule 5: Capability presence never blocks

PRESENCE alone -> PASS or REVIEW, regardless of severity.

### Rule 6: Multiple WEAK signals escalate

3+ WEAK from independent channels -> CORRELATED.

### Rule 7: CAUSAL overrides WEAK

One CAUSAL path overrides 10 WEAK signals in opposite direction.

---

## 9. Provenance Requirements

Every BLOCK verdict MUST have:

1. At least one CAUSAL or CONFIRMED evidence entry
2. Source-sink path with file/line/symbol
3. Reachability determination with method
4. Activation context
5. Confidence score

Every REVIEW verdict MUST have:

1. At least one evidence entry above NONE
2. Documented reason for not reaching BLOCK

Every PASS verdict MUST have:

1. Evidence state = NONE (analysis performed) OR
2. Evidence state = PRESENCE with no threat signals OR
3. Explicit exculpatory evidence (for BLOCK -> PASS downgrade)

---

## 10. Forbidden Behaviors Summary

1. UNKNOWN -> PASS
2. UNKNOWN -> BLOCK
3. PRESENCE alone -> BLOCK
4. CVE severity alone -> BLOCK
5. Identity alone -> BLOCK
6. BLOCK without provenance
7. Evidence destruction across channels
8. Package-specific exceptions
9. Threshold-only decisions
10. "Seems better" without counterfactual
