# CANONICAL_EVIDENCE_MODEL.md

**Date**: 2026-08-17  
**Status**: STEP 2 Design  
**Derived from**: CURRENT_FINDING_SCHEMA.md audit + ScoringEngine requirements

---

## 1. CONCEPTUAL SEPARATION

The current system mixes six distinct concepts into a single "alert" object. The canonical model separates them:

```
SIGNAL → CAPABILITY → INTENT → EVIDENCE → CHAIN → VERDICT
```

| Concept | Definition | Example | Current source |
|---|---|---|---|
| **SIGNAL** | Raw observation from code | `child_process.exec(`, `process.env.X` | Regex rules, entropy detector |
| **CAPABILITY** | Abstract ability derived from signals | `PROCESS_SPAWN`, `SECRET_ACCESS` | CapabilityGraph, SemanticNormalizer |
| **INTENT** | What the capability is used for | `remote execution`, `exfiltration` | mapIntent (post-hoc) |
| **EVIDENCE** | Proof that intent is malicious | `download + execute`, `env + network` | Taint-Lite, ThreatIntel, Lifecycle |
| **CHAIN** | Correlated capabilities forming attack | `SECRET → DECODE → NETWORK` | CapabilityGraph paths |
| **VERDICT** | Decision based on chain confidence | `BLOCK`, `REVIEW`, `PASS` | RiskOrchestrator |

---

## 2. CURRENT STATE: CONCEPTS ARE MIXED

### Example: CAPABILITY_CHAIN alert

```js
{
  type: 'CAPABILITY_CHAIN',           // CHAIN (but named as type)
  description: '...',                  // NARRATIVE (not structured)
  riskLevel: 10,                       // VERDICT-adjacent (severity)
  classification: 'SECURITY',          // META (not used by scoring)
  evidence: ['SECRET', 'NETWORK'],     // EVIDENCE (but just names)
  intent: 'EXFILTRATION',              // INTENT (correct)
}
```

This single alert contains CHAIN + EVIDENCE + INTENT + VERDICT-adjacent severity, but the ScoringEngine can't distinguish them because they're flattened.

### Example: Regex rule alert

```js
{
  type: 'jenkins-withCredentials-exposure',  // SIGNAL (rule name)
  description: '...',                         // NARRATIVE
  riskLevel: 8,                               // VERDICT-adjacent
  classification: 'SECURITY',                 // META
  line: 'withCredentials([$usernameVariable..  // SIGNAL evidence
  intent: 'EXECUTION',                        // INTENT (post-hoc)
}
```

This is a SIGNAL that gets treated as a full finding. The ScoringEngine sees severity 8 and doesn't know it's just a pattern match, not a confirmed capability.

---

## 3. CANONICAL SCHEMA

### 3a. Signal (atomic observation)

```ts
interface Signal {
  id: string;                    // unique signal ID
  detector: string;              // which detector produced this
  type: string;                  // signal type (e.g. 'REGEX_MATCH', 'ENTROPY_HIGH')
  category: string;              // 'EXECUTION' | 'NETWORK' | 'SECRET' | 'OBFUSCATION' | 'SUPPLY_CHAIN' | 'PERSISTENCE'
  severity: number;              // 0-10, detector's raw severity
  confidence: number;            // 0-1, how confident the detector is
  evidence: string;              // raw evidence (matched text, decoded payload, etc.)
  file: string;                  // source file
  line?: number;                 // line number (if available)
  lineEnd?: number;              // end line (if multi-line)
  content?: string;              // matched content snippet
}
```

**Producers**: Regex rules, Entropy detector, Unicode detector, ThreatIntel  
**Consumers**: CapabilityGraph (aggregates signals into capabilities)

### 3b. Capability (abstract ability)

```ts
interface Capability {
  id: string;                    // unique capability ID
  type: string;                  // 'PROCESS_SPAWN' | 'SECRET_ACCESS' | 'NETWORK_EXFIL' | 'OBFUSCATION' | 'LIFECYCLE_ABUSE' | 'PERSISTENCE'
  signals: string[];             // IDs of signals that produced this capability
  confidence: number;            // 0-1, aggregate confidence from signals
  file: string;                  // source file
  line?: number;                 // primary line (if determinable)
  metadata: {
    source?: string;             // for PROCESS_SPAWN: 'child_process.exec'
    sink?: string;               // for NETWORK_EXFIL: 'fetch()'
    transform?: string[];        // for OBFUSCATION: ['BASE64', 'HEX']
  }
}
```

**Producers**: CapabilityGraph (from signals), SemanticNormalizer (from intent nodes)  
**Consumers**: ChainBuilder (correlates capabilities into chains)

### 3c. Intent (behavioral purpose)

```ts
interface Intent {
  category: string;              // 'EXECUTION' | 'EXFILTRATION' | 'OBFUSCATION' | 'SUPPLY_CHAIN_TAMPERING' | 'CI_CD_ABUSE' | 'PERSISTENCE' | 'PRIVILEGE_ABUSE' | 'POLICY_VIOLATION'
  confidence: number;            // 0-1
  capabilities: string[];        // IDs of capabilities that suggest this intent
}
```

**Producers**: mapIntent (from capability type), SemanticNormalizer (from intent nodes)  
**Consumers**: ScoringEngine (INTENT_MATRIX lookup)

### 3d. Evidence (proof of malicious behavior)

```ts
interface Evidence {
  id: string;
  type: string;                  // 'CAPABILITY_CHAIN' | 'COORDINATED_EXFIL' | 'KNOWN_C2' | 'LIFECYCLE_DROPPER' | 'DIRECT_URL_DEP'
  description: string;           // human-readable explanation
  severity: number;              // 0-10
  confidence: number;            // 0-1
  capabilities: string[];        // IDs of capabilities involved
  signals: string[];             // IDs of signals involved
  chain?: string[];              // ordered capability chain (if applicable)
  file: string;
  provenance: string;            // 'DIFF_NEW' | 'DIFF_MODIFIED' | 'HISTORICAL' | 'TEST' | 'GENERATED'
  isNewInDiff: boolean;          // whether this is new in the PR diff
  exploitability: number;        // 0-1, how exploitable this is
}
```

**Producers**: CapabilityGraph (chains), Taint-Lite (correlation), ThreatIntel (IOC match), Lifecycle (script analysis)  
**Consumers**: ChainBuilder, ScoringEngine

### 3e. Chain (correlated attack path)

```ts
interface Chain {
  id: string;
  type: string;                  // 'EXFILTRATION_CHAIN' | 'EXECUTION_CHAIN' | 'SUPPLY_CHAIN' | 'OBFUSCATION_CHAIN'
  capabilities: string[];        // ordered capability IDs
  evidence: string[];            // evidence IDs supporting this chain
  severity: number;              // 0-10, derived from weakest link
  confidence: number;            // 0-1, Bayesian posterior
  file: string;                  // primary file (or 'multi-file' for cross-file)
  isMultiFile: boolean;          // whether chain spans multiple files
  tags: string[];                // for ScoringEngine chainBonus: ['EXECUTION', 'EXFILTRATION']
}
```

**Producers**: ChainBuilder (from capabilities + evidence)  
**Consumers**: ScoringEngine (chainBonusScore, BayesianEngine)

### 3f. Finding (unified output for verdict)

```ts
interface Finding {
  // Identity
  id: string;
  type: string;                  // evidence type
  
  // Severity
  severity: number;              // 0-10
  riskLevel: number;             // same as severity (compat)
  
  // Intent
  intent: string;                // from Intent.category
  
  // Context
  file: string;
  _fullPath: string;
  provenance: string;
  isNewInDiff: boolean;
  exploitability: number;
  
  // Chain information
  chainTags: string[];           // from Chain.tags
  signals: string[];             // from Evidence.signals
  
  // Evidence
  evidence: string[];            // structured evidence
  description: string;           // human-readable
  
  // Meta
  classification: string;        // 'SECURITY' | 'OBFUSCATION' | 'POLICY'
  confidence: number;            // 0-1
}
```

**Producers**: FindingBuilder (assembles from Evidence + Chain + Context)  
**Consumers**: ScoringEngine, RiskOrchestrator, finalizeVerdict

---

## 4. PRODUCTION PIPELINE

```
                    ┌─────────────┐
                    │   Content   │
                    └──────┬──────┘
                           ↓
              ┌────────────────────────┐
              │   Signal Extraction    │
              │  (Regex, Entropy, IOC) │
              └────────────┬───────────┘
                           ↓
                    Signal[]
                           ↓
              ┌────────────────────────┐
              │  Capability Mapping    │
              │ (CapabilityGraph,      │
              │  SemanticNormalizer)   │
              └────────────┬───────────┘
                           ↓
                    Capability[]
                           ↓
              ┌────────────────────────┐
              │  Intent Classification │
              │     (mapIntent)        │
              └────────────┬───────────┘
                           ↓
                    Intent
                           ↓
              ┌────────────────────────┐
              │  Evidence Assembly     │
              │ (Taint-Lite, ThreatIntel│
              │  Lifecycle, Capability)│
              └────────────┬───────────┘
                           ↓
                    Evidence[]
                           ↓
              ┌────────────────────────┐
              │  Chain Building        │
              │ (Correlation Engine)   │
              └────────────┬───────────┘
                           ↓
                    Chain[]
                           ↓
              ┌────────────────────────┐
              │  Finding Assembly      │
              │ (FindingBuilder)       │
              └────────────┬───────────┘
                           ↓
                    Finding[]
                           ↓
              ┌────────────────────────┐
              │  Scoring Engine        │
              │ (Bayesian + Context)   │
              └────────────┬───────────┘
                           ↓
                    Score
                           ↓
              ┌────────────────────────┐
              │  Verdict               │
              │ (BLOCK/REVIEW/PASS)    │
              └────────────────────────┘
```

---

## 5. MAPPING: CURRENT → CANONICAL

| Current field | Canonical location | Notes |
|---|---|---|
| `alert.type` | `Signal.type` or `Evidence.type` | Depends on detector |
| `alert.riskLevel` | `Signal.severity` or `Evidence.severity` | Raw severity |
| `alert.severity` (string) | **ELIMINATE** | Use numeric only |
| `alert.classification` | `Finding.classification` | Keep as-is |
| `alert.evidence` | `Evidence.chain` or `Signal.content` | Depends on detector |
| `alert.intent` | `Intent.category` | Already correct |
| `alert.line_number` | `Signal.line` | Keep as-is |
| `alert.line` | `Signal.content` | Keep as-is |
| `alert.description` | `Evidence.description` | Keep as-is |
| `alert._file` | `Finding.file` | Already correct |
| `alert._fullPath` | `Finding._fullPath` | Already correct |
| `alert.confidence` | `Signal.confidence` or `Evidence.confidence` | Per-entity |
| `alert.heuristicReasons` | `Signal.metadata.heuristicReasons` | Move to metadata |

---

## 6. WHAT SCORINGENGINE NEEDS FROM FINDING

The ScoringEngine's `computeRankScore(f)` expects:

| Field | Source in canonical model | How to derive |
|---|---|---|
| `f.severity` / `f.riskLevel` | `Finding.severity` | Direct from Evidence |
| `f.intent` | `Finding.intent` | Direct from Intent.category |
| `f.file` / `f._fullPath` | `Finding.file` | Direct from context |
| `f.provenance` | `Finding.provenance` | From diff analysis |
| `f.chainTags` | `Finding.chainTags` | From Chain.tags |
| `f.signals` | `Finding.signals` | From Evidence.signals |
| `f.isNewInDiff` | `Finding.isNewInDiff` | From diff analysis |
| `f.exploitability` | `Finding.exploitability` | From Evidence calculation |

---

## 7. IMPLEMENTATION STRATEGY

### Phase 1: Minimal enrichment (QW-0.5a)

Add to `scanFile` output WITHOUT changing detector logic:

```js
{
  ...alert,
  _file: filename,
  _fullPath: filename,
  intent: mapIntent(alert.type),
  // NEW:
  confidence: deriveConfidence(alert),  // from riskLevel
  chainTags: deriveChainTags(alert),    // from type/classification
  signals: deriveSignals(alert),        // from evidence
}
```

This is backwards-compatible and enables ScoringEngine to activate more mechanisms.

### Phase 2: Shadow scoring (QW-0.5b)

Add `provenance`, `isNewInDiff`, `exploitability` behind feature flag:

```js
{
  ...alert,
  provenance: options.provenance || 'UNKNOWN',
  isNewInDiff: options.isNewInDiff || false,
  exploitability: deriveExploitability(alert),
}
```

### Phase 3: Full canonical model (future)

Refactor detectors to produce Signal/Capability/Evidence separately, then assemble into Finding.

---

## 8. DERIVATION FUNCTIONS

### deriveConfidence(alert)

```js
function deriveConfidence(alert) {
  const sev = alert.riskLevel || alert.severity || 5;
  // Higher severity → higher confidence (rough heuristic)
  if (sev >= 9) return 0.95;
  if (sev >= 7) return 0.85;
  if (sev >= 5) return 0.70;
  if (sev >= 3) return 0.55;
  return 0.40;
}
```

### deriveChainTags(alert)

```js
function deriveChainTags(alert) {
  const tags = [];
  const type = (alert.type || '').toUpperCase();
  if (type.includes('EXEC') || type.includes('PROCESS') || type.includes('SPAWN') || type.includes('SHELL')) tags.push('EXECUTION');
  if (type.includes('NETWORK') || type.includes('FETCH') || type.includes('HTTP') || type.includes('EXFIL')) tags.push('EXFILTRATION');
  if (type.includes('SECRET') || type.includes('KEY') || type.includes('ENV') || type.includes('TOKEN')) tags.push('SECRET');
  if (type.includes('OBFUSC') || type.includes('ENTROPY') || type.includes('BASE64')) tags.push('OBFUSCATION');
  if (type.includes('LIFECYCLE') || type.includes('INSTALL') || type.includes('DEPENDENCY')) tags.push('SUPPLY_CHAIN');
  if (type.includes('PERSIST') || type.includes('FS') || type.includes('WRITE')) tags.push('PERSISTENCE');
  return tags;
}
```

### deriveSignals(alert)

```js
function deriveSignals(alert) {
  // For CapabilityGraph alerts, signals are the evidence array
  if (alert.type === 'CAPABILITY_CHAIN' && Array.isArray(alert.evidence)) {
    return alert.evidence;
  }
  // For regex alerts, signal is the matched line
  if (alert.line) {
    return [alert.line.substring(0, 100)];
  }
  // For lifecycle alerts, signal is the script content
  if (alert.script) {
    return [alert.script];
  }
  return [];
}
```

---

*Design derived from: CURRENT_FINDING_SCHEMA.md + ScoringEngine source analysis*
