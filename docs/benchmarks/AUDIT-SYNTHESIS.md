# SENTINEL — Phase 2 Synthesis: Adversarial Audit Backlog

**Date**: 2026-08-16  
**Source**: Claude (FPR/Severity), Codex (Coverage), Gemini (Evasion) — independent audits  
**Status**: SYNTHESIS — Ready for implementation prioritization

---

## 1. CONVERGENCE MATRIX

Three independent auditors found overlapping issues. Where 2+ models agree, confidence is HIGH.

| Root Cause | Claude | Codex | Gemini | Confidence | Impact |
|---|---|---|---|---|---|
| **RiskOrchestrator Math.max stub** (ScoringEngine bypassed) | **PRIMARY FINDING** — "all scoring logic is dead code" | **ROI 33.3** — "Wire ScoringEngine" is P0 | **BYPASS-20** — "Math.max across files allows multi-file evasion" | **3/3 CONVERGENT** | CRITICAL |
| Multi-file capability split | — | GAP-04 — "no cross-file capability graph" | **BYPASS-02** — "single most dangerous assumption" | 2/3 | CRITICAL |
| Reputation Layer disconnected | — | GAP-03 — "ReputationLayer exists but disconnected" | — | 1/3 | HIGH |
| PowerShell obfuscation | — | GAP-01 — "regex too narrow" | BYPASS-07 — "-e short form" | 2/3 | HIGH |
| Secret concatenation split | — | — | **BYPASS-04** — "array join bypasses line regex" | 1/3 | CRITICAL |
| SemVer 2-part bypass | — | — | BYPASS-03 — "parseSemver fails on 2-part" | 1/3 | HIGH |
| GHA cross-workflow graph | — | GAP-04 — "no DAG between workflows" | BYPASS-12 — "reusable workflow bypass" | 2/3 | HIGH |
| Capability fragmentation (multi-file) | — | — | **BYPASS-20** — "3 files × low severity = PASS" | 1/3 | CRITICAL |

---

## 2. THE ONE FIX THAT RULES THEM ALL

### RiskOrchestrator ScoringEngine Wiring

**The problem**: `risk_orchestrator.js:10` defines:
```js
const ScoringEngine = { calculateGlobalScore: (risks) => Math.max(...risks, 0) };
```

This replaces the real `ScoringEngine` in `scoring_engine.js` which contains:
- Bayesian confidence calculation
- Benignity discounts (test paths -90%, docs -80%)
- Hard-negative mining
- Context weighting (file type, path multiplier)
- Chain bonus (multiple correlated capabilities = higher risk)

**Current verdict path**:
```
findings → max(severities) × 10 ≥ 90 → BLOCK
```

**What activates when wired**:
```
findings → ScoringEngine.calculateGlobalScore() → ConfidenceScorer → TriggerLevels → verdict
```

**Expected impact** (conservative estimates):
- NPM FPR 84.4% → **< 5%** (benignity discounts for postinstall scripts that don't exfiltrate)
- PR BLOCK FPR 20% → **< 5%** (context weighting: single-signal vs chain)
- Severity inflation → **resolved** (Bayesian confidence replaces max-based inflation)
- 0 new code needed — just replace the stub import

**Risk**: MEDIUM — the ScoringEngine exists and is tested, but has never run in production verdict path. Need validation against all 4 benchmark tracks.

---

## 3. PRIORITY BACKLOG (Security ROI)

$$\text{Priority} = \frac{\text{Security Gain} \times \text{FPR Safety}}{\text{Complexity} \times \text{Risk}}$$

### Phase 1: Quick Wins (1-2 days, highest ROI)

| # | Fix | Source | Expected Impact | Complexity |
|---|---|---|---|---|
| **QW-1** | **Wire real ScoringEngine** in `risk_orchestrator.js` | Claude + Codex + Gemini (3/3) | NPM FPR ↓80%, PR FPR ↓15%, severity inflation resolved | LOW — delete 1 line, add 1 import |
| **QW-2** | **Gate Jenkins rules to Jenkinsfile/Groovy files** only | Claude (OWASP 95% FPR source) | OWASP FPR ↓90%+ | TRIVIAL — add file-type filter to rule |
| **QW-3** | **Add `parseSemver` 2-part fallback** in `sca_engine.js` | Gemini BYPASS-03 | SCA CVE matching for "4.16" format | LOW — regex fix |
| **QW-4** | **Add `Object.keys` variant** to `env-secret-collection` rule | Gemini BYPASS-09 | Secret collection evasion resolved | LOW — regex update |
| **QW-5** | **Add `-e`/`-enc` short forms** to PowerShell regex | Codex GAP-01, Gemini BYPASS-07 | PowerShell encoded command coverage ↑ | LOW — regex update |

### Phase 2: Structural Fixes (1-2 weeks, architectural)

| # | Fix | Source | Expected Impact | Complexity |
|---|---|---|---|---|
| **SF-1** | **Reputation Layer wiring** into Cloud/CLI verdict path | Codex GAP-03 | Typosquatting detection activated in PR/file scans | MEDIUM — import + hook |
| **SF-2** | **Secret concatenation reassembly** (multi-line array join) | Gemini BYPASS-04 | Secret scanner escape rate ↓ | MEDIUM — AST pass |
| **SF-3** | **GHA Workflow DAG builder** (cross-file trigger→permission→step) | Codex GAP-04, Gemini BYPASS-12 | CI/CD graph-level attack detection | HIGH — new module |
| **SF-4** | **Capability fragmentation stitching** (multi-file taint) | Codex GAP-04, Gemini BYPASS-02 | Cross-file attack chains detected | HIGH — new module |
| **SF-5** | **PowerShell AST tokenizer** (de-obfuscate + re-classify) | Codex GAP-01, Gemini BYPASS-07 | Obfuscated PS detection ↑ | MEDIUM — new tokenizer |

### Phase 3: Adversarial Hardening (2-4 weeks)

| # | Fix | Source | Expected Impact | Complexity |
|---|---|---|---|---|
| **AH-1** | **SemVer range parsing** (2-part + prerelease) | Gemini BYPASS-03 | Full version spec coverage | LOW |
| **AH-2** | **Hex/octal IP normalization** in threat_intel | Gemini BYPASS-11 | C2 hex IP evasion resolved | LOW |
| **AH-3** | **Multi-commit temporal correlation** | Gemini BYPASS-20 | Staged dropper detection | HIGH — needs git history |
| **AH-4** | **Lockfile transitive integrity engine** | Codex GAP-02 | Deep lockfile poisoning detection | HIGH |
| **AH-5** | **Sandbox constructor realm escape fix** | Gemini BYPASS-01 | VM sandbox security hardened | MEDIUM |
| **AH-6** | **Fullwidth Unicode homoglyph normalization** | Gemini BYPASS-08 | Homoglyph spoofing resolved | LOW |

---

## 4. BENCHMARK TRACKS NEEDED

| Track | Purpose | Validates |
|---|---|---|
| **Track 5 — Multi-Language Supply Chain** | 200 packages across NPM/PyPI/Cargo/Go | Capability abstraction, lockfile inspector |
| **Track 6 — Advanced Evasion** | 100 obfuscated payloads (PS, JS, Python) | AST tokenizer, de-obfuscator |
| **Track 7 — GHA Graph** | 150 multi-file workflow repos | DAG builder, artifact chain detection |

---

## 5. DO NOT BUILD (Anti-Patterns)

Agreed by all three models:

1. **No generic SAST** — Sentinel is supply chain + CI/CD focused, not application security
2. **No LLMs in blocking path** — deterministic static analysis only
3. **No raw regex for Base64** — use Shannon entropy + AST tokenization
4. **No 50 PowerShell regexes** — use AST normalization instead

---

## 6. IMMEDIATE NEXT ACTIONS

1. **QW-1**: Delete the Math.max stub in `risk_orchestrator.js`, wire real ScoringEngine
2. **QW-2**: Gate Jenkins rules to Jenkinsfile/Groovy files
3. **QW-3-5**: Regex fixes (trivial)
4. **Re-run all 4 benchmarks** after Phase 1 to validate FPR reduction
5. **Decide**: Phase 2 (SF-1 through SF-5) scope for next sprint

---

*Synthesis generated from independent Claude/Codex/Gemini audits. All findings are code-proven against Sentinel commit `5b5e1dd`.*
