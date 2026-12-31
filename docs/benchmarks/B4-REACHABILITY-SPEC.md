# B4 — Reachability Specification

## Status: DRAFT — Formal reachability model with provenance.

---

## 1. Definition

Reachability answers: **Is the vulnerable/suspicious code actually executable in the context of this package?**

### States

| State | Definition | Verdict Impact |
|-------|-----------|----------------|
| REACHABLE | Confirmed path from entry point to vulnerable code | Can produce BLOCK |
| NOT_REACHABLE | Confirmed path exists but does NOT reach vulnerable code | REVIEW/PASS |
| UNKNOWN | Cannot determine (insufficient analysis) | REVIEW (NEVER BLOCK) |

### Never Allow

- `reachability = "REACHABLE"` without provenance
- UNKNOWN → BLOCK
- NOT_REACHABLE → BLOCK

---

## 2. Provenance Requirement

Every reachability determination must include:

```json
{
  "reachability": "REACHABLE",
  "source": "PackageExecutionGraph",
  "entryFile": "index.js",
  "entrySymbol": "require('child_process')",
  "dependency": "lodash@4.17.20",
  "path": [
    "index.js:10 → require('./utils')",
    "utils.js:42 → child_process.exec(cmd)",
    "main.js:55 → utils.execute(cmd)"
  ],
  "confidence": 0.91,
  "analysisMethod": "static-import-chain"
}
```

### For NOT_REACHABLE

```json
{
  "reachability": "NOT_REACHABLE",
  "source": "PackageExecutionGraph",
  "entryFile": "index.js",
  "dependency": "lodash@4.17.20",
  "reason": "lodash is used for utility functions only; no code path reaches vulnerable merge function",
  "confidence": 0.85,
  "analysisMethod": "static-import-chain"
}
```

### For UNKNOWN

```json
{
  "reachability": "UNKNOWN",
  "source": "PackageExecutionGraph",
  "reason": "package has dynamic require; cannot statically determine which modules are loaded",
  "confidence": 0.0
}
```

---

## 3. Analysis Methods

### Method 1: Static Import Chain

Follow `require()` / `import` from entry points. If the vulnerable module is in the import graph → REACHABLE.

**Strengths**: Deterministic, fast
**Weaknesses**: Misses dynamic require, eval-based loading

### Method 2: Symbol Trace

From entry point, trace function calls to the vulnerable function. Requires knowing the exported symbol.

**Strengths**: More precise than import chain
**Weaknesses**: Requires symbol-level analysis

### Method 3: Configuration Analysis

Check if the vulnerable feature is configured/enabled. E.g., if CVE is in TLS but package doesn't use TLS → NOT_REACHABLE.

**Strengths**: Can prove NOT_REACHABLE
**Weaknesses**: Requires configuration understanding

### Method 4: Absence (UNKNOWN)

If none of the above methods can determine reachability → UNKNOWN.

**Never** default to REACHABLE.

---

## 4. Interaction with VulnIntel

```
VulnIntel: CVE exists
Reachability: REACHABLE + activation + severity >= 8
→ BLOCK

VulnIntel: CVE exists
Reachability: REACHABLE + severity < 8
→ REVIEW

VulnIntel: CVE exists
Reachability: UNKNOWN
→ REVIEW (NEVER BLOCK)

VulnIntel: CVE exists
Reachability: NOT_REACHABLE + severity < 7
→ PASS

VulnIntel: CVE exists
Reachability: NOT_REACHABLE + severity >= 7
→ REVIEW
```

---

## 5. Implementation Notes

1. Reachability analysis runs AFTER PackageExecutionGraph
2. Entry points are determined by PackageExecutionGraph (not just `main`)
3. Dynamic require → UNKNOWN (not REACHABLE)
4. eval() loading → UNKNOWN
5. Native addons → separate analysis (native_artifact.js)
6. Confidence decreases with analysis distance from entry point
