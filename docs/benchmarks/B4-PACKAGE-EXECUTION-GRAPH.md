# B4 — Package Execution Graph

## Status: DRAFT — What files exist, what's executable, analysis tiers.

---

## 1. Problem

`package.json main` does not represent the full executable surface. Evidence from B2.10:

- `event-stream@4.0.1`: main=index.js, malicious code in transitive dep
- `purejs@1.0.0`: obfuscated loader in non-main file
- `botnet@0.1.0`: C2 code in non-main file
- `node-tls@1.0.0`: native addon not in main
- `loady@1.0.1`: native .node binary

---

## 2. File State Model

Three distinct states for every file in the package:

| State | Definition | How Determined |
|-------|-----------|----------------|
| DISCOVERED | File exists in the package | File system traversal |
| REACHABLE | File is imported/required from an entry point | Import chain analysis |
| EXECUTED | File is confirmed to run in normal usage | Import chain + no guards + not lazy |

**Critical distinction**: DISCOVERED does not imply REACHABLE. REACHABLE does not imply EXECUTED.

Example:
```
index.js imports utils.js
  DISCOVERED: index.js, utils.js, test.js, README.md
  REACHABLE:  index.js, utils.js
  EXECUTED:   index.js, utils.js (if no conditional guards)
  UNKNOWN:    lazy-loaded module (might or might not execute)
```

### Rules

```
DISCOVERED + no REACHABLE evidence -> do not analyze for behavioral threats
REACHABLE + no EXECUTED evidence   -> analyze but reduce confidence
REACHABLE + EXECUTED confirmed     -> full analysis
EXECUTED UNKNOWN                   -> treat as REACHABLE (conservative)
```

### Provenance

Every REACHABLE/EXECUTED determination must include:

```json
{
  "file": "utils.js",
  "state": "REACHABLE",
  "importedBy": ["index.js:10"],
  "importType": "require",
  "confidence": 0.9,
  "guards": [],
  "lazy": false
}
```

---

## 3. Graph Model

```
package.json
  ↓
┌─────────────────────────────────────┐
│ ENTRY POINTS                        │
│   main, exports, bin, browser, module│
│   ↓                                 │
│ RUNTIME MODULES                     │
│   files referenced by entry points  │
│   via require/import                │
│   ↓                                 │
│ LAZY MODULES                        │
│   dynamic require targets           │
│   conditional imports               │
│   ↓                                 │
│ LIFECYCLE                           │
│   preinstall, install, postinstall  │
│   prepare, prepublish               │
│   ↓                                 │
│ NATIVE ARTIFACTS                    │
│   .node, .dll, .so, .dylib          │
│   ELF, PE, Mach-O, WASM             │
│   ↓                                 │
│ TEST/EXAMPLE/DOC                    │
│   test files, examples, docs        │
└─────────────────────────────────────┘
```

---

## 3. Node Types

| Type | Description | Analysis Weight |
|------|-------------|-----------------|
| ENTRYPOINT | Package entry (main, exports, bin) | Tier 0 |
| RUNTIME_MODULE | Required/imported by entry | Tier 1 |
| LAZY_MODULE | Dynamic require target | Tier 2 |
| LIFECYCLE | Install/prepublish scripts | Tier 0 |
| NATIVE_ARTIFACT | Binary/WASM file | Tier 3 |
| TEST | Test files | Tier 3 (low) |
| EXAMPLE | Example files | Tier 3 (low) |
| DOC | Documentation | Skip |

---

## 4. Analysis Tiers

### Tier 0 — Always Analyze

```
package.json
lock metadata
lifecycle scripts (preinstall, install, postinstall)
entry points (main, exports, bin)
```

### Tier 1 — Always Analyze

```
runtime reachable JS/TS
files imported by entry points
exports map targets
bin script targets
```

### Tier 2 — Analyze If Signals Exist

```
unreachable JS files
dynamic loader targets
suspicious examples
files with high entropy
```

### Tier 3 — Analyze If Artifacts Present

```
native binaries (.node, .dll, .so)
WASM modules
files with executable magic bytes
```

---

## 5. Output

```json
{
  "package": "lodash@4.17.20",
  "nodes": [
    {
      "path": "index.js",
      "type": "ENTRYPOINT",
      "tier": 0,
      "size": 1200,
      "executable": true
    },
    {
      "path": "lodash.js",
      "type": "RUNTIME_MODULE",
      "tier": 1,
      "size": 54000,
      "executable": true,
      "importedBy": ["index.js"]
    }
  ],
  "lifecycle": {
    "scripts": {},
    "hasPostinstall": false
  },
  "nativeArtifacts": [],
  "analysisTier": 1
}
```

---

## 6. Implementation Notes

1. Graph is built from package.json + file system traversal
2. Import resolution follows require/import chains
3. Dynamic require targets are marked LAZY_MODULE (Tier 2)
4. Lifecycle scripts are always Tier 0
5. Native artifacts are detected by magic bytes, not file extension
6. Test/example/doc files are deprioritized but not skipped
