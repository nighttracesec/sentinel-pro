# CURRENT_FINDING_SCHEMA.md

**Date**: 2026-08-17  
**Status**: STEP 1 Audit Complete  
**Scope**: Cloud Worker scanner (`packages/worker/core/scanner/index.js`)

---

## 1. FINDING GENERATION PIPELINE

```
scanFile(filename, content, authorMeta, options)
  │
  ├─ [1] CapabilityGraph.trace(content)
  │      → CAPABILITY_CHAIN alerts
  │
  ├─ [2] Regex Rule Matching (compiledRules from YAML)
  │      → rule.id alerts
  │
  ├─ [3] SemanticNormalizer.analyze(content)
  │      → SEMANTIC_* alerts
  │
  ├─ [4] Taint-Lite Coordination
  │      → COORDINATED_NETWORK_EXFIL alert
  │
  ├─ [5] ThreatIntel IOC matching
  │      → KNOWN_C2_DOMAIN alerts
  │
  ├─ [6] Entropy + Unicode detection
  │      → HIGH_ENTROPY / INVISIBLE_CHARS alerts
  │
  ├─ [7] Lifecycle script analysis (package.json only)
  │      → MALICIOUS_LIFECYCLE_SCRIPT / DIRECT_URL_DEPENDENCY alerts
  │
  └─ [8] mapIntent() — post-hoc intent assignment
         → adds intent field to all alerts
```

---

## 2. PER-DETECTOR SCHEMA

### 2a. CapabilityGraph (index.js:72-85)

```js
{
  type: 'CAPABILITY_CHAIN',
  description: `Detected dangerous capability flow: ${origin} -> ${destination}`,
  riskLevel: p.severity,          // number 3-10
  classification: 'SECURITY',
  evidence: [origin, ...intermediate, destination],  // string[]
  heuristicReasons: [...] | null  // {signal, weight}[] or null
}
```

**Missing**: file, intent, line_number, line, provenance, chainTags, isNewInDiff, exploitability, signals

### 2b. Regex Rules (index.js:91-106)

```js
{
  line_number: index + 1,         // number
  type: rule.id,                  // string (e.g. 'jenkins-withCredentials-exposure')
  description: rule.description,  // string
  riskLevel: rule.severity,       // number 0-10
  classification: 'SECURITY',
  line: line.trim().substring(0, 500)  // string
}
```

**Missing**: file, intent (added later by mapIntent), provenance, chainTags, isNewInDiff, exploitability, signals

### 2c. SemanticNormalizer (index.js:109-119)

```js
{
  type: `SEMANTIC_${node}`,       // e.g. 'SEMANTIC_SECRET_ACCESS'
  description: `Normalized semantic intent detected: ${node}`,
  riskLevel: 8,                   // HARDCODED
  classification: 'SECURITY',
  intent: mapIntent(`SEMANTIC_${node}`)  // string
}
```

**Missing**: file, line_number, provenance, chainTags, isNewInDiff, exploitability, signals, evidence

### 2d. Taint-Lite Coordination (index.js:122-133)

```js
{
  type: 'COORDINATED_NETWORK_EXFIL',
  description: 'Detected suspicious coordination between sensitive data access and network exfiltration capabilities.',
  riskLevel: 10,                  // HARDCODED
  classification: 'SECURITY',
  intent: 'EXFILTRATION'
}
```

**Missing**: file, line_number, evidence, provenance, chainTags, isNewInDiff, exploitability, signals

### 2e. ThreatIntel IOC (index.js:138-156)

```js
{
  type: 'KNOWN_C2_DOMAIN',
  description: `Known ${ioc.campaign || 'malicious'} domain referenced in diff: ${ioc.domain}.`,
  riskLevel: number,              // mapped from ioc.severity
  classification: 'SECURITY',
  intent: 'C2',
  evidence: [ioc.domain]          // string[]
}
```

**Missing**: file, line_number, provenance, chainTags, isNewInDiff, exploitability, signals

### 2f. Entropy/Unicode (index.js:159-171)

```js
{
  line_number: a.line,            // number
  type: a.type,                   // string
  description: a.message,         // string
  riskLevel: number,              // 10 or 7
  classification: 'OBFUSCATION',
  intent: 'OBFUSCATION'
}
```

**Missing**: file, provenance, chainTags, isNewInDiff, exploitability, signals

### 2g. Lifecycle Scripts (lifecycle_filter.js:111-121)

```js
{
  script: scriptName,             // string
  type: 'MALICIOUS_LIFECYCLE_SCRIPT',
  message: `High-risk script detected in '${scriptName}'.`,
  evidence: string,               // multi-line string (NOT array)
  riskLevel: number,              // 7-10
  severity: 'CRITICAL',
  author: string,
  impact: string,
  remediation: string
}
```

**Missing**: file, line_number, intent (added later), provenance, chainTags, isNewInDiff, exploitability, signals

### 2h. Direct URL Dependency (lifecycle_filter.js:142-153)

```js
{
  script: 'dependency',
  type: 'DIRECT_URL_DEPENDENCY',
  message: `Package '${name}' is loaded from a direct URL instead of registry.`,
  evidence: string,               // "name: version"
  riskLevel: 8,
  severity: 'CRITICAL',
  author: string
}
```

**Missing**: file, line_number, intent (added later), provenance, chainTags, isNewInDiff, exploitability, signals

---

## 3. ENRICHMENT IN scanDirectory (index.js:209-216)

After scanFile, `scanDirectory` adds:

```js
{
  ...alert,
  _file: file.item,               // filename only
  _fullPath: file.fullPath,       // absolute path
  intent: mapIntent(a.type),     // string
  confidence: 0.6,               // HARDCODED
  severity: normalizeSeverity(a)  // number 0-10
}
```

**This enrichment is ONLY applied by scanDirectory, NOT by scanFile.**

When `scanFile` is called directly (as in the PR benchmark), findings get NO file path, NO confidence, NO severity normalization.

---

## 4. FIELDS THE SCORINGENGINE EXPECTS BUT DOESN'T GET

| Field | Used by | Current source | Status |
|---|---|---|---|
| `file` / `_fullPath` | contextWeight, benignityDiscount, hardNegative, lifecycle check | scanDirectory only | **MISSING from scanFile** |
| `severity` / `riskLevel` | computeRankScore base severity | All detectors | **Present** but inconsistent |
| `intent` | INTENT_MATRIX lookup, BayesianEngine | mapIntent post-hoc | **Present** after mapIntent |
| `provenance` | provenanceWeight, benignityDiscount | Never set | **MISSING** — defaults to HISTORICAL |
| `chainTags` | chainBonusScore | Never set | **MISSING** — always [] |
| `signals` | chainBonusScore (signals.length > 3) | Never set | **MISSING** — always [] |
| `isNewInDiff` | new file bonus (+5%) | Never set | **MISSING** — always false |
| `exploitability` | exploitability weight (15%) | Never set | **MISSING** — defaults to 0.5 |
| `confidence` | scanDirectory hardcodes 0.6 | scanDirectory only | **Present** but wrong (should be Bayesian) |
| `_fullPath` | All context mechanisms | scanDirectory only | **MISSING from scanFile** |

---

## 5. SCHEMA INCONSISTENCIES

### 5a. evidence field type

| Detector | evidence type |
|---|---|
| CapabilityGraph | `string[]` (array) |
| Lifecycle Scripts | `string` (multi-line) |
| ThreatIntel | `string[]` (array) |
| Regex rules | **no evidence field** |

The ScoringEngine doesn't use `evidence` directly, but `finalizeVerdict` does for `evidenceGraph`. Inconsistent types will cause issues.

### 5b. severity vs riskLevel

| Detector | Uses |
|---|---|
| CapabilityGraph | `riskLevel` |
| Regex rules | `riskLevel` |
| SemanticNormalizer | `riskLevel` (hardcoded 8) |
| Taint-Lite | `riskLevel` (hardcoded 10) |
| Lifecycle | `riskLevel` + `severity` (string) |

The `normalizeSeverity` function maps string severity to number, but many detectors already use numeric `riskLevel`. The string `severity` field in lifecycle alerts is redundant and confusing.

### 5c. classification field

| Detector | classification |
|---|---|
| CapabilityGraph | 'SECURITY' |
| Regex rules | 'SECURITY' |
| SemanticNormalizer | 'SECURITY' |
| Entropy | 'OBFUSCATION' |
| Lifecycle | **none** |

The ScoringEngine doesn't use `classification`, but it could be useful for context.

---

## 6. WHAT EACH DETECTOR ACTUALLY KNOWS

### CapabilityGraph

**Knows**: source → transform → sink chains, severity calculation  
**Doesn't know**: file path, provenance, whether this is new in diff, exploitability  
**Could provide**: chainTags (from path origin/destination), signals (from evidence array)

### Regex Rules

**Knows**: line number, matched text, rule severity  
**Doesn't know**: file path (from scanFile), intent (added post-hoc), provenance, context  
**Could provide**: nothing new without file context

### SemanticNormalizer

**Knows**: normalized intent nodes (SECRET_ACCESS, NETWORK_CAPABILITY, etc.)  
**Doesn't know**: file path, line numbers, severity context  
**Could provide**: intent (already does), but riskLevel is always 8 (wrong)

### Taint-Lite Coordination

**Knows**: SECRET_ACCESS + NETWORK_CAPABILITY correlation  
**Doesn't know**: file path, which specific secrets, which network calls  
**Could provide**: chainTags (SECRET_ACCESS + NETWORK = EXFILTRATION chain)

### ThreatIntel

**Knows**: matched IOC domain, campaign, severity  
**Doesn't know**: file path, line number  
**Could provide**: nothing new

### Lifecycle Scripts

**Knows**: script name, normalized content, risk score, dangerous commands, obfuscation evidence  
**Doesn't know**: file path (it's always package.json, but the alert doesn't say so)  
**Could provide**: chainTags (LIFECYCLE + DANGEROUS_COMMAND = SUPPLY_CHAIN)

---

## 7. GAP SUMMARY

### Critical gaps (must fix for ScoringEngine to work)

1. **No file path in scanFile output** — contextWeight, benignityDiscount, hardNegative all fail
2. **No provenance** — ScoringEngine defaults to HISTORICAL for everything
3. **No chainTags** — chainBonusScore always returns 0
4. **No signals** — chainBonusScore signals.length check always fails
5. **No isNewInDiff** — new file bonus never activates
6. **No exploitability** — defaults to 0.5 (neutral)

### Minor gaps (nice to have)

7. **No confidence field from scanFile** — scanDirectory hardcodes 0.6
8. **No line numbers from CapabilityGraph** — can't pinpoint which line triggered
9. **Evidence type inconsistency** — array vs string
10. **Redundant severity/severity string** — confusing

---

## 8. RECOMMENDATION: MINIMAL ENRICHMENT SET

For QW-0.5, enrich in `scanFile` (not just scanDirectory):

```js
// Add to every alert in scanFile:
{
  ...alert,
  _file: filename,           // already available as parameter
  _fullPath: filename,       // same as _file in scanFile context
  intent: mapIntent(alert.type),  // already done at line 178
}
```

For QW-0.5b, add behind feature flag:

```js
{
  ...alert,
  provenance: 'DIFF_NEW',   // or 'HISTORICAL' based on diff context
  chainTags: deriveChainTags(alert),  // from CapabilityGraph path
  signals: deriveSignals(alert),      // from evidence array
  isNewInDiff: true/false,           // needs diff context
  exploitability: deriveExploitability(alert),  // needs heuristic
}
```

---

*Audit based on: `packages/worker/core/scanner/index.js` @ commit `5b5e1dd`*
