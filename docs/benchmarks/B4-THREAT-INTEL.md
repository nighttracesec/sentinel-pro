# B4 — Threat Intelligence

## Status: DRAFT — Malware detection without CVE, separate from VulnIntel.

---

## 1. Problem

VulnIntel detects known vulnerabilities (CVE/GHSA). It does NOT detect:

- Malicious releases
- Dependency confusion
- Typosquatting with malicious payload
- Credential stealers
- Botnets
- Lifecycle malware
- Sabotage packages
- Obfuscated loaders
- Native malware

These require a separate intelligence layer.

---

## 2. Three-Layer Model

```
VulnerabilityIntel
    ↓
known vulnerabilities (CVE/GHSA)
    ↓
REACHABILITY analysis
    ↓
EXPLOITABILITY assessment

ThreatIntel
    ↓
known malicious packages/releases
    ↓
external advisory databases
    ↓
community threat feeds

BehaviorEngine
    ↓
new malicious behavior (no prior advisory)
    ↓
capability flow analysis
    ↓
evidence path confirmation
```

---

## 3. ThreatIntel Sources

| Source | Type | Update Frequency |
|--------|------|-----------------|
| OSV | Vulnerability + some malware | Daily |
| GitHub Advisory Database | Vulnerability + security advisories | Daily |
| NVD | Vulnerability | Daily |
| npm security advisories | Malware + vulnerability | Real-time |
| Public malware reports | Malware campaigns | Ad-hoc |
| Security research | New attack patterns | Ad-hoc |

---

## 4. ThreatIntel Normalization

All sources normalize to:

```json
{
  "advisoryId": "GHSA-xxxx",
  "cve": "CVE-2026-1234",
  "package": "malicious-pkg",
  "affectedRange": "<=1.0.0",
  "fixedVersion": "1.0.1",
  "severity": 10,
  "threatType": "MALWARE",
  "source": "GitHub Advisory",
  "confidence": 1.0,
  "evidence": "Known credential stealer",
  "publishedAt": "2026-01-15"
}
```

---

## 5. Relationship to BehaviorEngine

ThreatIntel handles **known** threats. BehaviorEngine handles **unknown** threats.

```
Known threat → ThreatIntel → BLOCK/REVIEW
Unknown threat → BehaviorEngine → EvidencePath → BLOCK/REVIEW
```

BehaviorEngine is the EvidenceGraph 2.0 + CapabilityGraph pipeline. It detects threats that have no prior advisory.

---

## 6. Multi-Source Deduplication

When multiple sources report the same vulnerability:

1. Use highest severity
2. Use most specific affected range
3. Merge fixed versions (take earliest)
4. Combine confidence scores
5. Report all advisory IDs

Never: "first CVE wins."

---

## 7. Implementation Notes

1. ThreatIntel runs concurrently with VulnIntel
2. Both produce evidence entries for the Ledger
3. ThreatIntel entries have higher priority than VulnIntel in conflict resolution
4. Unknown threats (no advisory) go through BehaviorEngine
5. Multi-source deduplication uses package + affected range as key
