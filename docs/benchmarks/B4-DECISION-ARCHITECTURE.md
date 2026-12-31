# B4 — Decision Architecture

## Status: DRAFT — Evidence-driven verdict model for Sentinel.

---

## 1. Core Question

> What evidence does Sentinel need to justify BLOCK, REVIEW, or PASS?

The answer is NOT "a score threshold." The answer is a specific combination of evidence types, strengths, and provenance.

---

## 2. Verdict Definitions

### BLOCK

**Definition**: Sentinel has sufficient evidence that this package poses an active security threat that should be blocked from installation/merge.

**Requirements**:
- At least one CONFIRMED evidence path (source->sink with provenance), OR
- Vulnerability: REACHABLE reachability + activation != UNKNOWN + severity >= 8, OR
- ThreatIntel: CONFIRMED external attribution (npm advisory, security research), OR
- Multiple independent signals converging on CORRELATED or above

**Never produced when**:
- Evidence state is UNKNOWN (uncertainty)
- Evidence state is PRESENCE only (capability without flow)
- Evidence state is WEAK (single weak signal)
- VulnIntel severity alone (no reachability)
- Identity alone (no behavioral confirmation)
- Evidence is absent (NONE class)

### REVIEW

**Definition**: Sentinel has evidence that warrants human investigation but is insufficient for BLOCK.

**Produced when**:
- Vulnerability exists but reachability is UNKNOWN
- Vulnerability exists but is NOT_REACHABLE with HIGH/CRITICAL severity
- Capability presence exists without confirmed malicious flow
- Multiple weak signals converge
- Identity anomaly detected (typosquat, confusion) without behavioral confirmation
- Native artifact present without confirmed malicious imports/strings

### PASS

**Definition**: Sentinel has evidence state NONE (analyzed, nothing found), or PRESENCE with no threat signals, or explicit exculpatory evidence.

**Evidence state**: NONE or PRESENCE (with no correlated+ threat)

**Never produced when**: UNKNOWN, WEAK, CORRELATED, CAUSAL, CONFIRMED

### UNKNOWN

**Definition**: Sentinel could not determine the threat level. Analysis was incomplete or not possible.

**Evidence state**: UNKNOWN

**Verdict**: Always REVIEW. Never PASS (unclean != clean). Never BLOCK (uncertainty never justifies blocking).

**Provenance**: The reason for uncertainty must be documented.

---

## 3. Evidence Dimensions (Two Independent Axes)

### Axis 1: Threat Type

What kind of threat is this?

| Threat Type | Definition |
|-------------|-----------|
| MALWARE | Known malicious package (ThreatIntel match) |
| VULNERABILITY | Known CVE/GHSA affecting this version |
| SUPPLY_CHAIN | Dependency confusion, compromised release |
| TYPOSQUAT | Name similarity attack |
| CONFUSION | Namespace confusion (scoped vs unscoped) |
| LIFECYCLE | Malicious install/postinstall script |
| NATIVE | Suspicious native binary (ELF/PE/Mach-O) |
| BEHAVIORAL | Suspicious capability flow (source→sink) |
| IDENTITY | Publisher anomaly, version anomaly, new package |
| NONE | No threat detected |

### Axis 2: Evidence Strength

How strong is the evidence for this threat?

| Evidence Strength | Definition |
|-------------------|-----------|
| NONE | No evidence found |
| PRESENCE | Capability/feature exists but no flow context |
| WEAK | Single weak signal (suspicious dependency, low confidence) |
| CORRELATED | Multiple signals agree but no confirmed path |
| CAUSAL | Confirmed evidence path (source→sink) with provenance |
| CONFIRMED | Multiple independent causal paths OR external verification |

### Verdict Matrix

The combination of Threat Type × Evidence Strength produces the verdict:

| | NONE | PRESENCE | WEAK | CORRELATED | CAUSAL | CONFIRMED |
|---|---|---|---|---|---|---|
| MALWARE | - | REVIEW | BLOCK | BLOCK | BLOCK | BLOCK |
| VULNERABILITY | - | REVIEW | REVIEW | REVIEW* | BLOCK* | BLOCK |
| SUPPLY_CHAIN | - | REVIEW | REVIEW | BLOCK | BLOCK | BLOCK |
| TYPOSQUAT | - | REVIEW | REVIEW | REVIEW | BLOCK | BLOCK |
| CONFUSION | - | REVIEW | REVIEW | REVIEW | REVIEW | BLOCK |
| LIFECYCLE | - | REVIEW | REVIEW | REVIEW | BLOCK | BLOCK |
| NATIVE | - | REVIEW | REVIEW | REVIEW | REVIEW | BLOCK |
| BEHAVIORAL | - | PASS | REVIEW | REVIEW | BLOCK | BLOCK |
| IDENTITY | - | PASS | REVIEW | REVIEW | REVIEW | REVIEW |
| NONE | PASS | PASS | PASS | PASS | PASS | PASS |

*BLOCK requires reachability = REACHABLE + activation context + severity >= 8

### Interpretation Rules

1. **Single channel**: Use the matrix directly
2. **Multiple channels**: Take the HIGHEST verdict across all channels
3. **Conflicting channels**: Use conflict resolution (B4-CONFLICT-RESOLUTION.md)
4. **Vulnerability + reachability**: BLOCK only when REACHABLE + activation + HIGH/CRITICAL
5. **Capability only**: PRESENCE never produces BLOCK
6. **Unknown reachability**: Vulnerability produces REVIEW, never BLOCK

---

## 4. Evidence Ledger Contract

Every component produces evidence entries. The ledger accumulates them.

```json
{
  "id": "uuid",
  "type": "VULNERABILITY|CAPABILITY|FLOW|LIFECYCLE|IDENTITY|NATIVE|DEPENDENCY|BEHAVIOR",
  "threatType": "MALWARE|VULNERABILITY|SUPPLY_CHAIN|...",
  "source": "VulnIntel|CapabilityGraph|EvidenceGraph|ActivationGraph|ThreatIntel|IdentityEngine",
  "package": "lodash@4.17.20",
  "file": "index.js",
  "location": {"line": 42, "column": 10},
  "activation": "INSTALL|RUNTIME|BOTH|UNKNOWN",
  "reachability": "REACHABLE|NOT_REACHABLE|UNKNOWN",
  "confidence": 0.85,
  "severity": 9,
  "provenance": {
    "path": ["index.js:10", "utils.js:42"],
    "sourceSymbol": "require('child_process')",
    "sinkSymbol": "exec(userInput)",
    "transformations": ["string.concat"]
  },
  "dependencies": ["dep1@1.0.0"],
  "timestamp": "2026-08-21T00:00:00Z"
}
```

### Ledger Rules

1. **No destruction**: No component can delete evidence from another
2. **Addition only**: Components can add new evidence
3. **Confidence adjustment**: Components can reduce confidence of existing evidence (mark as contradicted)
4. **Provenance required**: Every BLOCK verdict must have provenance entries
5. **Auditability**: Every verdict change must have a machine-readable rationale

---

## 5. Decision Pipeline

```
Package Input
    ↓
PackageExecutionGraph (what files exist, what's executable)
    ↓
Tier 0-3 Analysis (lifecycle, entry points, runtime, native)
    ↓
Evidence Ledger (accumulate all evidence)
    ↓
Threat Classification (classify each evidence entry)
    ↓
Evidence Strength Assessment (strengthen/weaken each entry)
    ↓
Conflict Resolution (resolve contradictions)
    ↓
Verdict Determination (matrix lookup)
    ↓
Provenance Assembly (attach paths to verdict)
    ↓
Output: BLOCK / REVIEW / PASS + reasons + provenance
```

### No Score in the Pipeline

The pipeline does NOT use a numeric score as the primary decision mechanism. Evidence classification and matrix lookup produce the verdict. A score may be computed AFTER the verdict as a summary, but it never drives the decision.

---

## 6. Relationship to B2.11

B2.11 introduced:
- BLOCK monotonicity (legacy BLOCK → not PASS without exculpatory)
- VulnIntel precedence (vulnerabilityFindings → VULNERABILITY_INTELLIGENCE class)

B4 preserves these and adds:
- Two-axis model (threat type × evidence strength)
- Evidence ledger (no destruction)
- Conflict resolution matrix
- Reachability with provenance
- Package execution graph
- Multi-source intelligence

B4 does NOT:
- Modify B2.11 frozen artifacts
- Change the corpus
- Alter metric definitions
- Touch the holdout
