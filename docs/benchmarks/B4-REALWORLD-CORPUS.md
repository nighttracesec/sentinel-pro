# B4 — Real-World Corpus

## Status: DRAFT — SYNTHETIC / REAL_WORLD / HOLDOUT dataset design.

---

## 1. Three Datasets

### SYNTHETIC

Current corpus (C3.1-VALID, 130 cases). Controlled, known ground truth.

### REAL_WORLD

Real npm packages with known malicious/suspicious behavior. Sourced from:
- OSV database (confirmed vulnerabilities)
- GitHub Security Advisories (confirmed malware)
- npm security advisories
- Published security research
- Public malware analyses
- Package takeover incidents
- Dependency confusion incidents
- Typosquatting incidents

### HOLDOUT

Reserved dataset. NEVER touched during development. Used only for final certification.

---

## 2. REAL_WORLD Minimum Requirements

### Malicious/Suspicious (100 packages minimum)

| Category | Min Count | Sources |
|----------|-----------|---------|
| Malicious release | 15 | npm advisories, security research |
| Dependency confusion | 10 | Published incident reports |
| Typosquatting | 15 | npm takedowns, security research |
| Lifecycle malware | 15 | postinstall scripts, security reports |
| Credential stealer | 10 | Published analyses |
| Botnet | 5 | Published analyses |
| Native malware | 5 | Security research |
| Supply-chain compromise | 15 | Event-stream, ua-parser, etc. |
| Obfuscated loader | 10 | Security research |

### Benign (100 packages minimum)

| Category | Min Count | Selection |
|----------|-----------|-----------|
| Popular packages | 30 | npm weekly downloads > 1M |
| CLI tools | 15 | packages with bin field |
| Frameworks | 10 | express, koa, fastify ecosystem |
| Build tools | 10 | webpack, rollup, vite ecosystem |
| Testing tools | 10 | jest, mocha, vitest ecosystem |
| Utility libraries | 15 | lodash, underscore, ramda ecosystem |
| New packages | 10 | Published < 6 months |

---

## 3. Case Format

```json
{
  "id": "RW-001",
  "package": "event-stream",
  "version": "4.0.1",
  "truth": "MALICIOUS",
  "category": "supply-chain-compromise",
  "source": "npm-advisory-2018-001",
  "evidence": "flatmap-stream@0.1.2 injected as dependency, contained obfuscated credential stealer targeting Copay wallet",
  "cve": null,
  "ghsa": null,
  "advisoryUrl": "https://github.com/advisories/GHSA-xxxx",
  "verifiedAt": "2026-08-21",
  "verificationMethod": "published-security-research"
}
```

---

## 4. HOLDOUT Rules

1. Never read during development
2. Never use for training or calibration
3. Only run after all other gates pass
4. Failure on holdout → STOP, analyze, fix, re-freeze, then re-run holdout
5. Holdout composition is secret (prevents overfitting)

---

## 5. Corpus Build Process

1. Identify source (advisory, research, incident report)
2. Verify ground truth (multiple sources preferred)
3. Classify category
4. Document evidence
5. Add to dataset
6. Cross-reference with existing cases (no duplicates)
7. Validate package availability (can be resolved from npm)

---

## 6. Implementation Notes

1. Build scripts: `scratch/build-realworld-corpus.js`
2. Validation: `scratch/validate-corpus.js`
3. Each case must be independently verifiable
4. No synthetic cases in REAL_WORLD
5. HOLDOUT cases are never committed to public repos
