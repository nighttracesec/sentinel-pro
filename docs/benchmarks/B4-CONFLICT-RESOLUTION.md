# B4 — Conflict Resolution Matrix

## Status: DRAFT — How Sentinel resolves conflicting evidence across channels.

---

## 1. Problem

Multiple evidence channels can produce contradictory signals:

```
CapabilityGraph: child_process → EXECUTION (PRESENCE)
EvidenceGraph:   no attacker-controlled source
VulnIntel:       no CVE
ActivationGraph: runtime
Package Persona: CLI tool
```

This should NOT automatically produce BLOCK. The absence of attacker-controlled input is exculpatory.

---

## 2. Channel Hierarchy

When channels conflict, precedence (highest first):

| Priority | Channel | Rationale |
|----------|---------|-----------|
| 1 | ThreatIntel (CONFIRMED) | External verification of known malicious package |
| 2 | EvidenceGraph (CONFIRMED) | Direct causal evidence with provenance |
| 3 | VulnIntel + Reachability (REACHABLE) | Known vulnerability in reachable code |
| 4 | EvidenceGraph (CAUSAL) | Confirmed path without external verification |
| 5 | Lifecycle (CAUSAL path) | Install-time execution with confirmed dangerous ops |
| 6 | Supply-chain Identity + Behavioral | Confusion/typosquat with behavioral signal |
| 7 | VulnIntel (UNKNOWN reachability) | Known vulnerability, reachability unclear |
| 8 | BehaviorEngine (CORRELATED) | Multiple behavioral signals, no confirmed path |
| 9 | Native Artifact (CORRELATED) | Suspicious binary with indicators |
| 10 | CapabilityGraph (PRESENCE) | Capability exists, no flow context |
| 11 | Identity (WEAK) | New package, publisher anomaly |

### Critical Distinction: ThreatIntel vs BehaviorEngine

| | ThreatIntel | BehaviorEngine |
|---|---|---|
| What it detects | KNOWN malicious packages | NEW malicious behavior |
| Evidence source | External advisory (npm, GHSA, research) | Internal analysis (flow, capability) |
| BLOCK requires | CONFIRMED external attribution | CAUSAL evidence path |
| REVIEW threshold | WEAK attribution | CORRELATED signals |
| BLOCK without path | YES (external verification is sufficient) | NO (must have causal path) |

ThreatIntel BLOCK is justified because external humans have verified the package is malicious. BehaviorEngine BLOCK requires internal causal evidence because we are making the determination ourselves.

---

## 3. Conflict Rules

### Rule 1: Higher priority wins

If ThreatIntel says MALWARE and CapabilityGraph says PRESENCE → BLOCK (ThreatIntel wins).

### Rule 2: Absence is not exculpatory for BLOCK→PASS

If legacy verdict is BLOCK and EvidenceGraph finds nothing → REVIEW (not PASS). Evidence absence doesn't prove innocence.

### Rule 3: Absence IS exculpatory for new BLOCK

If no channel produces evidence above WEAK → no new BLOCK.

### Rule 4: Vulnerability requires reachability for BLOCK

VulnIntel alone (even CONFIRMED) → REVIEW. VulnIntel + REACHABLE + activation → BLOCK.

### Rule 5: Capability presence never blocks

CapabilityGraph PRESENCE alone → PASS or REVIEW (never BLOCK), regardless of severity.

### Rule 6: Conflicting severity

If two VulnIntel findings disagree on severity → use higher severity for REVIEW threshold, lower for BLOCK threshold.

### Rule 7: Multiple weak signals can escalate

3+ WEAK signals from independent channels → escalate to CORRELATED.

### Rule 8: Confirmed path overrides weak signals

One CAUSAL evidence path overrides 10 WEAK signals in the opposite direction.

---

## 4. Resolution Table

### Scenario: VulnIntel + No Reachability

```
VulnIntel: severity 10, CVE confirmed
Reachability: UNKNOWN
EvidenceGraph: no path
Activation: UNKNOWN
→ REVIEW (vulnerability exists, reachability unclear)
```

### Scenario: VulnIntel + Reachable

```
VulnIntel: severity 10, CVE confirmed
Reachability: REACHABLE
EvidenceGraph: vulnerable function reachable
Activation: RUNTIME
→ BLOCK (vulnerability in reachable runtime code)
```

### Scenario: Capability + No Flow

```
CapabilityGraph: child_process → EXECUTION
EvidenceGraph: no attacker-controlled source
VulnIntel: no CVE
Activation: runtime
Package Persona: CLI tool
→ PASS (capability presence without malicious flow)
```

### Scenario: Malicious Flow

```
EvidenceGraph: SECRET → encode → NETWORK (CAUSAL, confidence 0.9)
VulnIntel: no CVE
CapabilityGraph: fetch, crypto
Activation: RUNTIME
→ BLOCK (confirmed exfiltration path)
```

### Scenario: Typosquat + Behavioral

```
Identity: name similarity 0.89 to lodash
CapabilityGraph: child_process → EXECUTION
EvidenceGraph: postinstall → curl → download → exec (CAUSAL)
→ BLOCK (typosquat with confirmed malicious lifecycle)
```

### Scenario: Typosquat Only

```
Identity: name similarity 0.89 to lodash
CapabilityGraph: no dangerous capabilities
EvidenceGraph: no path
→ REVIEW (identity anomaly, no behavioral confirmation)
```

### Scenario: Native Artifact

```
NativeArtifact: PE binary, entropy 7.2, suspicious imports
CapabilityGraph: no JS capabilities
EvidenceGraph: no path
VulnIntel: no CVE
→ REVIEW (suspicious binary, no confirmed malicious behavior)
```

### Scenario: Multiple Weak Signals

```
CapabilityGraph: eval (PRESENCE)
DependencyClosure: 1 suspicious dep (WEAK)
Identity: new package (WEAK)
VulnIntel: no CVE
→ REVIEW (3 weak signals → CORRELATED)
```

---

## 5. Edge Cases

### Edge 1: BLOCK from RO, nothing from ED

RiskOrchestrator produced BLOCK based on scoring. EvidenceDecision finds no evidence.

→ BLOCK is maintained if legacyVerdict=BLOCK (B2.11 BLOCK monotonicity).

### Edge 2: REVIEW from VulnIntel, BLOCK from EvidenceGraph

VulnIntel says REVIEW (UNKNOWN reachability). EvidenceGraph says BLOCK (confirmed malicious flow).

→ BLOCK (EvidenceGraph has higher priority than VulnIntel with UNKNOWN reachability).

### Edge 3: All channels UNKNOWN

Every channel produces UNKNOWN or NONE.

→ REVIEW (insufficient evidence is not evidence of safety).

### Edge 4: Confirmed benign + CVE

Package has confirmed legitimate behavior (EvidenceGraph shows benign flow) but also has CVE.

→ REVIEW (CVE is an independent signal; legitimate behavior doesn't erase vulnerability).

---

## 6. Implementation Notes

1. Conflict resolution happens AFTER evidence ledger accumulation
2. Each evidence entry is classified by threat type and strength
3. The matrix lookup uses the highest-priority channel's classification
4. Multiple channels can escalate strength (WEAK + WEAK = CORRELATED)
5. Every resolution must produce a machine-readable rationale
