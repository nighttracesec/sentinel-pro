# B4 — Supply-Chain Identity

## Status: IMPLEMENTING

---

## 1. Problem

Package identity attacks exploit trust assumptions:
- **Typosquat**: `lodahs` vs `lodash`
- **Dependency Confusion**: internal name shadowed by public registry
- **Namespace Confusion**: `@scope/pkg` vs `pkg`
- **Publisher Change**: maintainers rotated, new publisher pushes malware
- **Package Takeover**: abandoned package re-registered
- **Version Anomaly**: version jump, pre-release in production, backdated versions
- **Registry Provenance**: no provenance, mismatched provenance

**Critical rule**: Identity signal alone → REVIEW. Identity + behavioral evidence → BLOCK.

---

## 2. Evidence Contract

```json
{
  "channel": "SUPPLY_CHAIN_IDENTITY",
  "type": "SUPPLY_CHAIN_IDENTITY",
  "signals": {
    "typosquat": {
      "detected": false,
      "target": null,
      "distance": null,
      "method": null
    },
    "dependencyConfusion": {
      "detected": false,
      "scope": null,
      "publicExists": false
    },
    "namespaceConfusion": {
      "detected": false,
      "unscoped": null,
      "scoped": null
    },
    "publisherChange": {
      "detected": false,
      "previousPublisher": null,
      "currentPublisher": null,
      "changeDate": null
    },
    "packageTakeover": {
      "detected": false,
      "previousOwner": null,
      "currentOwner": null,
      "gapDays": null
    },
    "versionAnomaly": {
      "detected": false,
      "type": null,
      "details": null
    },
    "provenance": {
      "hasProvenance": false,
      "matchedProvenance": false,
      "provenanceSource": null
    }
  },
  "compositeScore": 0.0,
  "severity": "LOW",
  "confidence": 0.3,
  "verdict": "REVIEW",
  "provenance": {
    "provider": "supply-chain-identity",
    "query": "package:lodash@4.17.21",
    "analyzedAt": "2026-08-21T00:00:00Z"
  }
}
```

---

## 3. Signal Detection

### 3.1 Typosquat

- Damerau-Levenshtein distance ≤ 2 from popular package
- Character substitution (l→1, o→0, rn→m)
- Prefix/suffix addition (`lodash-utils`, `lodash_`)
- Hyphen/underscore variants

### 3.2 Dependency Confusion

- Internal scope name exists on public registry
- Package name matches known internal naming patterns
- Version on public registry is higher than internal

### 3.3 Namespace Confusion

- `@scope/pkg` and `pkg` both exist
- Different maintainers
- Different download counts (magnitude difference)

### 3.4 Publisher Change

- Maintainer list changed in last 90 days
- New publisher has no history
- Publisher changed shortly before suspicious version

### 3.5 Package Takeover

- Ownership transfer detected
- Gap between old and new ownership
- New owner has limited history

### 3.6 Version Anomaly

- Version jump (e.g., 1.0.0 → 99.0.0)
- Pre-release in production dependencies
- Backdated publish timestamps
- Version exists only briefly

### 3.7 Registry Provenance

- No provenance attestation
- Provenance doesn't match build
- Provenance from untrusted builder

---

## 4. Composite Scoring

Each signal produces a weight:

| Signal | Weight | Threshold |
|--------|--------|-----------|
| Typosquat (distance ≤ 1) | 0.4 | REVIEW |
| Typosquat (distance = 2) | 0.2 | REVIEW |
| Dependency Confusion | 0.5 | REVIEW |
| Namespace Confusion | 0.3 | REVIEW |
| Publisher Change | 0.2 | REVIEW |
| Package Takeover | 0.3 | REVIEW |
| Version Anomaly | 0.2 | REVIEW |
| No Provenance | 0.1 | REVIEW |
| Mismatched Provenance | 0.3 | REVIEW |

Composite score = sum of triggered signal weights, capped at 1.0.

---

## 5. Verdict Rules

| Condition | Verdict |
|-----------|---------|
| compositeScore < 0.2 | PASS |
| compositeScore >= 0.2 && < 0.5 | REVIEW |
| compositeScore >= 0.5 && < 0.8 | REVIEW (high confidence) |
| compositeScore >= 0.8 | BLOCK |
| Any single signal weight >= 0.5 | REVIEW |
| Identity + behavioral evidence | BLOCK |

**Behavioral evidence** is provided by other channels (ThreatIntel, Native Artifact, Lifecycle). Supply-Chain Identity alone never blocks unless compositeScore >= 0.8.

---

## 6. Implementation

- `supply_chain_identity.js`: Main component
- Damerau-Levenshtein for typosquat detection
- Signal aggregation with weights
- No external API calls (v1 uses provided metadata)

---

## 7. Tests

- UNIT: each signal detector, scoring, verdict logic
- METAMORPHIC: reorder signals same score, same metadata same result
- ADVERSARIAL: edge cases, minimum thresholds, overflow
- DETERMINISM: identical input identical output
- ABLATION: no signals = PASS, single signal = REVIEW
- C3.1: regression against real-world package data
