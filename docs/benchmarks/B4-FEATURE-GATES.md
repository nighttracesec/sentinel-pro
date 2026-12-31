# B4 — Feature Gates Matrix

## Status: DRAFT — Track every feature with hypothesis, evidence, test, and decision.

---

## 1. Format

Each feature entry must have TWO hypotheses:

### Detection Hypothesis

Does this feature detect threats that were previously missed?

### Decision-Quality Hypothesis

Does this feature improve decision quality (precision, explainability, auditability) without increasing false positives?

| Field | Description |
|-------|-------------|
| Feature | Name of the component |
| Detection Hypothesis | What threats it should catch |
| Decision Hypothesis | How it improves decision quality |
| Test | How we verify both |
| Metric Impact | Expected effect on BLOCK recall, BLOCK FPR, REVIEW rate |
| Regressions | Known regressions or risks |
| Decision | KEEP / REFINE / REJECT / FREEZE |

---

## 2. Current Features (B2.11 Frozen)

| Feature | Detection Hypothesis | Decision Hypothesis | Test | Metric Impact | Regressions | Decision |
|---------|---------------------|---------------------|------|---------------|-------------|----------|
| VulnIntel (OSV) | Detect known CVEs | Attribute severity to packages | B1-VULN-VALID (38 tests) | +21.9% intervention recall | +18.7% REVIEW FPR | FREEZE |
| EvidenceDecision | Classify evidence strength correctly | Produce explainable verdicts | B2.11 policy (19 tests) | -2.7% BLOCK FPR, +27.3% REVIEW | REVIEW burden +18.7% | FREEZE |
| BLOCK Monotonicity | Prevent silent BLOCK->PASS | Maintain legacy risk decisions | A1-A5 tests | 0 FN regressions | None | FREEZE |
| VulnIntel Precedence | VulnIntel overrides PRESENCE | Correct evidence classification | B1-B7 tests | Correct classification | None | FREEZE |

---

## 3. Planned Features (B4)

### 3.1 EvidenceLedger

| Field | Value |
|-------|-------|
| Feature | EvidenceLedger |
| Detection Hypothesis | Centralized evidence prevents destruction across channels |
| Decision Hypothesis | Every verdict has machine-readable provenance |
| Test | Unit: ledger accumulates entries, no deletion, provenance attached |
| Metric Impact | No direct metric change; enables future features |
| Regressions | None (additive) |
| Decision | PENDING |

### 3.2 PackageExecutionGraph

| Field | Value |
|-------|-------|
| Feature | PackageExecutionGraph |
| Detection Hypothesis | Analyzing all entry points catches malware in non-main files |
| Decision Hypothesis | DISCOVERED/REACHABLE/EXECUTED states enable precise analysis scoping |
| Test | Unit: graph includes lifecycle, bin, exports. Corpus: event-stream, purejs, botnet |
| Metric Impact | +BLOCK recall for lifecycle/native malware |
| Regressions | Increased analysis time |
| Decision | PENDING |

### 3.3 Reachability 2.0

| Field | Value |
|-------|-------|
| Feature | Reachability with provenance |
| Detection Hypothesis | Real reachability catches CVE-in-reachable-code that UNKNOWN misses |
| Decision Hypothesis | Provenance for every REACHABLE/NOT_REACHABLE enables auditability |
| Test | Unit: provenance required. Corpus: UNKNOWN->BLOCK = 0 |
| Metric Impact | -BLOCK FPR, unchanged intervention recall |
| Regressions | More REVIEW (UNKNOWN reachability) |
| Decision | PENDING |

### 3.4 EvidenceGraph 2.0

| Field | Value |
|-------|-------|
| Feature | Source->Sink causal path model |
| Detection Hypothesis | Causal paths catch behavioral malware VulnIntel misses |
| Decision Hypothesis | Every BLOCK has an explainable source->sink path |
| Test | Unit: path structure, confidence levels. Corpus: malicious flow detection |
| Metric Impact | +BLOCK recall for behavioral malware |
| Regressions | Requires careful tuning to avoid FP |
| Decision | PENDING |

### 3.5 ThreatIntel

| Field | Value |
|-------|-------|
| Feature | Known malicious package detection |
| Detection Hypothesis | External threat feeds catch malware VulnIntel misses |
| Decision Hypothesis | CONFIRMED attribution justifies BLOCK without internal causal path |
| Test | Unit: multi-source dedup. Corpus: event-stream, flatmap-stream detected |
| Metric Impact | +BLOCK recall for known malware |
| Regressions | External dependency (feed availability) |
| Decision | PENDING |

### 3.6 NativeArtifact

| Field | Value |
|-------|-------|
| Feature | Binary/WASM detection and analysis |
| Detection Hypothesis | Native binary presence is a risk signal |
| Decision Hypothesis | Metadata extraction enables informed REVIEW decisions |
| Test | Unit: magic byte detection, entropy. Corpus: loady detected |
| Metric Impact | +REVIEW for native packages |
| Regressions | Increased REVIEW burden |
| Decision | PENDING |

### 3.7 LifecycleGraph

| Field | Value |
|-------|-------|
| Feature | Separate lifecycle analysis |
| Detection Hypothesis | Lifecycle scripts with dangerous operations are high-risk |
| Decision Hypothesis | Script->shell->network->exec path enables BLOCK with evidence |
| Test | Unit: script->shell->network->exec chain. Corpus: lifecycle malware |
| Metric Impact | +BLOCK for lifecycle abuse |
| Regressions | None (additive) |
| Decision | PENDING |

### 3.8 SupplyChainIdentity

| Field | Value |
|-------|-------|
| Feature | Typosquat, confusion, takeover detection |
| Detection Hypothesis | Identity anomalies correlate with malicious packages |
| Decision Hypothesis | Identity signals escalate REVIEW but never BLOCK alone |
| Test | Unit: name similarity, publisher anomaly. Corpus: typosquat cases |
| Metric Impact | +REVIEW for identity anomalies |
| Regressions | Increased REVIEW for new packages |
| Decision | PENDING |

### 3.9 PrototypePollution

| Field | Value |
|-------|-------|
| Feature | Separate mutation sink from exploit |
| Detection Hypothesis | Real exploits have attacker-controlled source reaching mutation sink |
| Decision Hypothesis | Generic rules suppress FP without package-specific exceptions |
| Test | Unit: sink vs exploit. Regression: express/socket.io/mongoose=PASS. Synthetic exploit=BLOCK |
| Metric Impact | -BLOCK FPR (fewer prototype pollution FP) |
| Regressions | None (fixes existing FP) |
| Decision | PENDING |

### 3.10 CapabilityGraph Refactor

| Field | Value |
|-------|-------|
| Feature | CAPABILITY != THREAT enforcement |
| Detection Hypothesis | Isolated capabilities are not threats |
| Decision Hypothesis | PRESENCE never produces BLOCK; threat requires flow evidence |
| Test | Unit: PRESENCE class. Regression: existing BLOCK cases preserved |
| Metric Impact | -BLOCK FPR (fewer capability-only blocks) |
| Regressions | Must not weaken confirmed malicious flow detection |
| Decision | PENDING |

---

## 4. Implementation Order

Per user mandate:

```
1. EvidenceLedger
2. PackageExecutionGraph
3. Reachability
4. EvidenceGraph 2.0
5. Lifecycle Graph
6. ThreatIntel
7. Native Artifact
8. Supply-chain Identity
9. Prototype Pollution
10. EvidenceDecision v3
11. Full corpus
12. Real-world corpus
13. Shadow Mode
```

---

## 5. Decision States

| State | Meaning |
|-------|---------|
| PENDING | Not yet implemented |
| IMPLEMENTED | Code exists, tests passing |
| ABLATION | Measured impact on metrics |
| COUNTERFACTUAL | Compared against baseline |
| CORPUS | Tested on full corpus |
| DECIDED | Final decision made |
| KEEP | Feature accepted |
| REFINE | Feature needs adjustment |
| REJECT | Feature removed |
| FREEZE | Feature frozen (B2.11 artifacts) |
