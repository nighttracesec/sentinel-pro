# B4 — Native Artifact Detection

## Status: IMPLEMENTING

---

## 1. Problem

Native binaries in npm packages can contain arbitrary code. JS-only analysis misses:
- Compiled C/C++ addons (.node, .dll, .so, .dylib)
- WebAssembly modules (.wasm)
- Pre-compiled binaries (.exe)

---

## 2. Detection

### Magic Bytes

| Format | Magic Bytes | Extension |
|--------|------------|-----------|
| ELF | `7f 45 4c 46` | .so, .elf |
| PE | `4d 5a` | .dll, .exe |
| Mach-O 32 | `fe ed fa ce` | .dylib |
| Mach-O 64 | `fe ed facf` | .dylib |
| Mach-O Fat | `ca fe ba be` | .dylib |
| WASM | `00 61 73 6d` | .wasm |
| Node addon | (ELF/PE/Mach-O inside) | .node |

---

## 3. Evidence Contract

```json
{
  "channel": "NATIVE_ARTIFACT",
  "type": "NATIVE_ARTIFACT",
  "threatType": "NATIVE",
  "file": "addon.node",
  "format": "PE",
  "architecture": "x64",
  "size": 24576,
  "entropy": 7.1,
  "imports": ["kernel32.dll", "ws2_32.dll"],
  "exports": ["init"],
  "strings": ["CreateProcess", "InternetOpenUrl"],
  "indicators": {
    "network": ["ws2_32.dll", "winhttp.dll"],
    "execution": ["kernel32.dll!CreateProcess", "kernel32.dll!VirtualAlloc"],
    "crypto": ["CryptEncrypt", "CryptDecrypt"],
    "packed": ["high entropy > 7.0", "few imports"]
  },
  "severity": "MEDIUM",
  "confidence": 0.7,
  "provenance": {
    "provider": "native-artifact",
    "query": "file:addon.node",
    "analyzedAt": "2025-01-01T00:00:00Z",
    "size": 24576,
    "entropy": 7.1
  }
}
```

---

## 4. Verdict Rules

| Signal | Severity | Verdict |
|--------|----------|---------|
| Native artifact present | MEDIUM | REVIEW |
| + suspicious imports (exec, network) | HIGH | REVIEW |
| + network + execution imports | CRITICAL | BLOCK |
| + packed indicators | MEDIUM | REVIEW |
| + crypto indicators | MEDIUM | REVIEW |
| + multiple high-risk indicators | HIGH | BLOCK |

---

## 5. Implementation

- `native_artifact.js`: Main component
- Analysis: magic bytes, entropy, string extraction, indicator classification
- No disassembly or sandbox execution in v1

---

## 6. Tests

- UNIT: format detection, entropy calculation, indicator classification
- METAMORPHIC: same content same result, reanalysis idempotent
- ADVERSARIAL: empty buffer, truncated files, valid but benign binaries
- DETERMINISM: identical input produces identical output
- ABLATION: no native files produce no evidence
- C3.1: regression against real-world package data
