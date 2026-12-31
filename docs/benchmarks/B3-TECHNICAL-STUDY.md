# B3 — Technical Study: CodeQL Flow Model & GitHub Dependency Review

## Status: COMPLETE — Reference study for Sentinel architecture decisions.

---

## 1. CodeQL Data Flow Model

### 1.1 Core Concept

CodeQL models security vulnerabilities as **data flowing from a source to a sink** through a graph. The fundamental query structure:

```
source → data-flow edges → transform/propagator → sink
```

A path query tracks information flow from possible starting points (`source`) to possible ending points (`sink`), recording every step along the way.

### 1.2 Configuration Model

```ql
module MyConfiguration implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node source) { ... }
  predicate isSink(DataFlow::Node source) { ... }
}
```

- `isSource()`: Where data may flow FROM (user input, env vars, network, etc.)
- `isSink()`: Where data may flow TO (exec, eval, network send, file write, etc.)

### 1.3 Flow Computation

```ql
module Flow = DataFlow::Global<MyConfiguration>;
import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "<message>"
```

- `DataFlow::Global`: Pure data flow (no taint)
- `TaintTracking::Global`: Includes taint propagation (string concat, format, etc.)
- `flowPath`: Computes actual paths between source and sink

### 1.4 Path Explanations

CodeQL generates **path explanations** — the exact sequence of nodes and edges that connect source to sink. This is viewable in VS Code and in code scanning alerts.

Each result has:
- Source node (where data originates)
- Sink node (where data is used dangerously)
- Path (sequence of edges connecting them)
- Confidence (implicit in path existence)

### 1.5 Key Design Decisions

1. **Sound over precise**: CodeQL is deliberately unsound (misses some flows) but precise (few false positives). It doesn't model all JavaScript perfectly — it models what it can track reliably.

2. **Framework-aware**: Specialized libraries for Express, React, Angular, etc. understand framework-specific data flow (req.body → res.send).

3. **Additional flow steps**: Custom predicates can add non-standard flow steps (e.g., global variables, prototype pollution).

4. **PathGraph**: The result is a graph, not just a verdict. Every finding has a explainable path.

---

## 2. GitHub Dependency Review

### 2.1 What It Does

GitHub Dependency Review checks a pull request for dependency changes and identifies:
- Newly introduced vulnerabilities
- Versions with known CVEs
- Licenses that may be problematic

### 2.2 How It Works

1. **Dependency diff**: Compares `package.json` / `package-lock.json` between base and head of PR
2. **Vulnerability check**: Each new/changed dependency is checked against GitHub Advisory Database
3. **Severity-based policy**: Configurable severity thresholds (low, medium, high, critical)
4. **Scope-based policy**: Direct vs transitive dependencies treated differently

### 2.3 Key Design Decisions

1. **PR-scoped**: Only analyzes what changed in the PR, not the entire codebase
2. **Dependency graph**: Uses the full dependency graph (direct + transitive)
3. **Advisory database**: Uses GitHub Advisory Database (same as Dependabot)
4. **No code analysis**: Does NOT analyze whether the vulnerable code is actually used
5. **Policy engine**: Configurable deny/allow lists and severity thresholds

### 2.4 Limitations

- No reachability analysis (doesn't check if vulnerable code is called)
- No behavioral analysis (doesn't check what the package does)
- No activation context (doesn't distinguish install-time vs runtime)
- Pure CVE matching against dependency versions

---

## 3. What Sentinel Does Differently

### 3.1 Sentinel vs CodeQL

| Aspect | CodeQL | Sentinel |
|--------|--------|----------|
| Scope | Single codebase | Package-level + dependency graph |
| Flow model | Source→Sink with path | Capability chains + evidence paths |
| Taint tracking | Full AST-level | Simplified (capability detection) |
| Path explanation | Exact node sequence | Evidence path with intent |
| Reachability | Full data flow | Limited (UNKNOWN default) |
| Activation | Not modeled | Install-time vs runtime |
| Package identity | N/A | Typosquatting, confusion |
| Lifecycle | Not analyzed | postinstall scripts analyzed |

**What Sentinel should adopt from CodeQL:**
1. Source→Sink model for evidence paths
2. Path explanations (every finding has a traceable path)
3. Confidence scoring based on path quality
4. Framework-aware analysis

**What Sentinel should NOT copy:**
1. Full AST-level analysis (too expensive for package scanning)
2. QL query language (Sentinel uses JS, not QL)
3. IDE integration (Sentinel is a scanner, not an IDE tool)

### 3.2 Sentinel vs GitHub Dependency Review

| Aspect | GH Dependency Review | Sentinel |
|--------|---------------------|----------|
| Scope | PR diff | Package-level |
| Vulnerability source | GitHub Advisory | OSV + multi-source |
| Reachability | None | UNKNOWN/REACHABLE/NOT_REACHABLE |
| Behavioral analysis | None | Capability detection + evidence paths |
| Activation context | None | Install-time vs runtime |
| Package identity | None | Typosquatting, confusion |
| Verdict | Severity threshold | BLOCK/REVIEW/PASS with evidence |

**What Sentinel should adopt from GH Dependency Review:**
1. PR-scoped analysis (only check what changed)
2. Dependency graph awareness
3. Severity-based policies
4. Grouped updates

**What Sentinel should NOT copy:**
1. No reachability (Sentinel must have it)
2. No behavioral analysis (Sentinel's differentiator)
3. Pure CVE matching (Sentinel combines CVE + behavior)

---

## 4. Recommendations for Sentinel Architecture

### 4.1 EvidenceGraph 2.0 — Adopt Source→Sink Model

```
SOURCE (user input, env, network, file)
  ↓
PROPAGATOR (string ops, assignments, returns)
  ↓
TRANSFORM (encode, decode, hash, format)
  ↓
BOUNDARY (network boundary, file boundary, exec boundary)
  ↓
SINK (exec, eval, network send, file write, prototype mutation)
```

Every path must have:
- Source with file/line/symbol
- Steps with file/line/operation
- Sink with file/line/symbol
- Confidence based on path quality
- Activation context (install-time, runtime, both)

### 4.2 Reachability — Adopt Evidence-Based Model

```
REACHABLE:
  source: "main.js:42"
  entryFile: "index.js"
  entrySymbol: "require('child_process')"
  dependency: "lodash@4.17.20"
  path: ["index.js:10", "utils.js:42", "main.js:55"]
  confidence: 0.91

NOT_REACHABLE:
  source: "test.js:5"
  reason: "test file, not in dependency graph"
  confidence: 0.85

UNKNOWN:
  reason: "no entry point analysis possible"
  confidence: 0.0
```

Never fabricate REACHABLE without evidence.

### 4.3 VulnIntel — Adopt Multi-Source Model

```
AdvisoryProvider interface:
  - OSV (current)
  - GitHub Advisory Database
  - NVD (National Vulnerability Database)
  - Vendor advisories
  - Project security advisories

Normalized output:
{
  advisoryId: "...",
  cve: "...",
  package: "...",
  affectedRange: "...",
  fixedVersion: "...",
  severity: 9,
  source: "OSV",
  confidence: 1.0
}
```

Multiple advisories for same package → report all, don't pick first.

### 4.4 CapabilityGraph — PRESENCE ≠ BLOCK

```
process.env → PRESENCE (not BLOCK)
process.env.SECRET → encode → HTTP POST → BLOCK (with evidence path)
child_process.exec → PRESENCE (not BLOCK)
child_process.exec(userInput) → BLOCK (with evidence path)
eval(userCode) → BLOCK (with evidence path)
```

Only BLOCK when there's a confirmed evidence path from source to sink.

### 4.5 Prototype Pollution — Separate Sinks

```
SINK_PRESENT:
  Object.assign(target, source)
  target[key] = value
  ∂(target)[key] = value

USER_CONTROLLED_INPUT:
  req.body
  req.params
  req.query
  URL parameters

EXPLOITABLE_FLOW:
  attacker-controlled source → prototype mutation sink
  (requires full evidence path)
```

BLOCK only when attacker-controlled input reaches prototype mutation sink.

---

## 5. Key Insight

The industry has solved the source→sink flow problem. Sentinel doesn't need to reinvent it. What Sentinel adds:

1. **Package-level scope** (CodeQL is codebase-level, GH is PR-level)
2. **Behavioral analysis** (neither CodeQL nor GH do this)
3. **Activation context** (neither models install-time vs runtime)
4. **Package identity** (neither checks typosquatting/confusion)
5. **Combined evidence** (neither combines CVE + behavior + identity)

The architecture should adopt the flow model from CodeQL, the dependency awareness from GH Dependency Review, and Sentinel's unique behavioral/identity analysis on top.
