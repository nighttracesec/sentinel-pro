# B4 — EvidenceDecision v3

## Status: IMPLEMENTING

---

## 1. Problem

EvidenceDecision v2 handles evidence paths, capability findings, dependency evidence, and vulnerability findings. It does NOT integrate:

- ThreatIntel (known malicious packages)
- Native Artifact (binary/WASM analysis)
- Supply-Chain Identity (typosquat, dependency confusion, etc.)
- Prototype Pollution (mutation sink + attacker-controlled source)

v3 integrates all B4 channels into a single arbitration.

---

## 2. New Input Channels

```javascript
{
  // Existing
  evidencePaths: [],
  capabilityFindings: [],
  dependencyEvidence: null,
  vulnerabilityFindings: null,
  
  // New B4 channels
  threatIntel: null,           // ThreatIntel V2 result
  nativeArtifact: null,        // NativeArtifact result
  supplyChainIdentity: null,   // SupplyChainIdentity result
  prototypePollution: null,    // PrototypePollution result
}
```

---

## 3. Channel Priority

| Channel | Priority | Can BLOCK Alone |
|---------|----------|-----------------|
| ThreatIntel | 1 (highest) | Yes (CONFIRMED) |
| VulnerabilityIntel | 2 | Yes (exploitable) |
| Prototype Pollution | 3 | Yes (causal path) |
| Native Artifact | 4 | No (REVIEW only) |
| Supply-Chain Identity | 5 | No (REVIEW only) |
| Evidence Paths | 6 | Yes (MALICIOUS_INTENT) |
| Capability Findings | 7 | No |
| Dependency Evidence | 8 | No |

---

## 4. Verdict Rules

| Condition | Verdict |
|-----------|---------|
| ThreatIntel CONFIRMED | BLOCK |
| VulnIntel exploit + activation | BLOCK |
| Prototype Pollution causal path | BLOCK |
| Native Artifact + high indicators | REVIEW |
| Supply-Chain Identity score >= 0.8 | BLOCK |
| EvidencePaths MALICIOUS_INTENT | BLOCK |
| Multiple REVIEW channels | BLOCK |
| Single REVIEW channel | REVIEW |
| All PASS | PASS |

---

## 5. Evidence Class Updates

Add new classes:
- `THREAT_INTELLIGENCE`: Known malicious package
- `NATIVE_BINARY`: Suspicious binary artifact
- `IDENTITY_ANOMALY`: Supply-chain identity attack
- `PROTOTYPE_ABUSE`: Prototype pollution exploit

---

## 6. Implementation

- Extend `arbitrate()` to accept new channels
- Add channel-specific extraction methods
- Update verdict logic with channel priority
- Maintain backward compatibility with v2 inputs

---

## 7. Tests

- UNIT: each new channel, priority ordering, backward compatibility
- METAMORPHIC: channel order independence, same input same output
- ADVERSARIAL: all channels active, conflicting signals, empty channels
- DETERMINISM: identical input identical output
- ABLATION: each channel off/on, only one channel active
- C3.1: regression against real-world package data
