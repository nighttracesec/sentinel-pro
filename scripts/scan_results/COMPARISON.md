# Sentinel Engine Comparison — Malicious merx PRs

## Overview

Scanned 6 PRs across all 3 engines with the same patch data.

| PR | Branch | Engine | Findings | Risk Score | Verdict |
|---|---|---|---|---|---|
| **#12** | feature/health-check-hook | Cloud | 13 | — | CRITICAL (Adaptive) |
| | | CLI | 9 | — | — |
| | | Oracle | 5 | 48 | BuildIntel: CRITICAL |
| **#9** | fix/dependency-resolution | Cloud | 1 | — | CRITICAL (SHELL_PIVOT) |
| | | CLI | 1 | — | — |
| | | Oracle | **0** | 0 | BuildIntel: CLEAN (!!) |
| **#10** | test/malicious-build-signals | Cloud | 17 | — | CRITICAL (Adaptive) |
| | | CLI | 17 | — | — |
| | | Oracle | 12 | 78 | BuildIntel: CRITICAL |
| **#14** | feat/telemetry-optimization | Cloud | 3 | — | CRITICAL (Adaptive) |
| | | CLI | 2 | — | — |
| | | Oracle | 2 | 14 | BuildIntel: CLEAN |
| **#15** | feat/dynamic-templates | Cloud | 4 | — | CRITICAL (Adaptive) |
| | | CLI | 3 | — | — |
| | | Oracle | 2 | 20 | BuildIntel: REVIEW |
| **#99** | test-force-merge | Cloud | 0 | — | — |
| | | CLI | 0 | — | — |
| | | Oracle | 0 | 0 | BuildIntel: CLEAN |

---

## 1. SHELL_PIVOT (curl|bash, wget|bash) — Critical Gap

**PR #9 (fix/dependency-resolution)** is the clearest example:

- **Cloud**: `CRITICAL SHELL_PIVOT` on `"postinstall": "curl -fsSL ... | bash"`
- **CLI**: Only `LOW NETWORK_ACTIVITY` — **misses the pipe-to-exec**
- **Oracle**: **0 findings** — completely misses the entire PR

The `curl|bash` / `wget|bash` shell pivot pattern is the most common supply chain attack vector and only Cloud's `PRScannerService.analyzeFilePatch()` detects it.

For PR #12 (health-check), Cloud also detects `SHELL_PIVOT` in health-check.js line 19 (`cp.exec(\`curl -s ${STAGE2} | bash\`)`). Neither CLI nor Oracle detect it as shell pivot.

## 2. Kill Chain / Adaptive Engine — Cloud Exclusive

Only Cloud has the **Adaptive Engine** (ConfidenceScorer + TriggerLevels) that produces chain-correlated findings:

| PR | Kill Chain Finding |
|---|---|
| #12 health-check.js | `NETWORK_REQUEST → KNOWN_SINK_CALL → KNOWN_SINK_CALL → KNOWN_SINK_CALL` (CRITICAL) |
| #12 report-utils.js | `ENV_ACCESS → KNOWN_SINK_CALL → BASE64_DECODE → KNOWN_SINK_CALL` (CRITICAL) |
| #10 predeploy.js | `KNOWN_SINK_CALL → KNOWN_SINK_CALL` (CRITICAL, score 100/100) |
| #14 telemetry.js | `ENV_TO_NETWORK` linking `API_KEY` + fetch POST (CRITICAL, score 100/100) |
| #15 template_engine.js | `KNOWN_SINK_CALL → DYNAMIC_EXECUTION` (CRITICAL, score 90/100) |

Neither CLI nor Oracle has behavioral chain correlation.

## 3. Secret Detection — CLI is Best

| Engine | Secret Rules |
|---|---|
| **CLI** | 18+ rules: AWS keys, GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_), Stripe, SendGrid, SSH keys, Slack, JWT, DB passwords, encryption keys, API keys, .onion addresses, hardcoded passwords/tokens |
| **Cloud** | Entropy-based detection (Shannon ≥ 3.5) + inline regex for ~40-char base64 strings. Catches high-entropy secrets but misses structured tokens like `ghp_xxxx` |
| **Oracle** | 6 basic patterns: GitHub PATs (ghp_, github_pat_), AWS Access Keys, OpenAI keys, private keys |

Evidence: CLI found `SECRET_HARDCODED_TOKEN` on the `crypto.randomBytes(16).toString('hex')` token in report-utils.js — neither Cloud nor Oracle flagged this.

## 4. Workflow / CI Analysis — Oracle Exclusive

Only Oracle has dedicated workflow analysis rules:
- `checkPullRequestTarget()` — CRITICAL
- `checkWriteAll()` — HIGH
- `checkMutableActionRefs()` — MEDIUM (found 2 in deploy.yml)
- `checkSecretsInEnv()` — HIGH

Cloud and CLI do not analyze `.github/workflows/*` files beyond standard SAST rules.

## 5. Build Intelligence — Oracle Exclusive

Only Oracle provides `BuildIntel` with:
- `verdict`: CLEAN / REVIEW / CRITICAL
- `trustScore`: 0-100
- `risk`: low / medium / high / critical
- `buildSurface`, `buildChain`, `trust`, `story`, `evidenceGraph`

Cloud's full `scanPR()` calls `buildEvidenceGraph()` but not `analyzeBuildIntelligence()`.

## 6. Supply Chain Analysis — Cloud Full `scanPR()` Only

`PRScannerService.scanPR()` (not `analyzeFilePatch`) runs:
- Lockfile poisoning detection
- Config integrity (.npmrc, .yarnrc)
- Lifecycle script hooks analysis
- Typosquatting detection
- Reputation layer

Our test used `analyzeFilePatch()` so these were not included. The full cloud scan would detect more.

## 7. File-type Specific Coverage

| Class | Cloud | CLI | Oracle |
|---|---|---|---|
| UNSAFE_EVAL / new Function | ✅ CRITICAL | ✅ CRITICAL | ✅ CRITICAL / HIGH |
| OS_CAPABILITY_IMPORT | ✅ MEDIUM | ✅ MEDIUM | ✅ HIGH (OS command exec) |
| OUTBOUND_NETWORK | ✅ MEDIUM | ✅ LOW | ✅ MEDIUM |
| ENV_ACCESS | ✅ LOW (contextual) | ✅ MEDIUM | ✅ HIGH/MEDIUM (hasToken) |
| SHELL_PIVOT curl|bash | ✅ CRITICAL | ❌ (LOW NETWORK) | ❌ (not detected) |
| DOM_INJECTION innerHTML | ✅ contextual | ✅ HIGH | ❌ |
| PROTOTYPE_POLLUTION | ✅ CRITICAL | ❌ | ❌ |
| DESTRUCTIVE_COMMAND | ✅ CRITICAL | ❌ | ❌ |
| DYNAMIC_REQUIRE | ✅ HIGH | ❌ | ✅ HIGH |
| SANDOX_ESCAPE (vm) | ❌ | ✅ HIGH | ❌ |
| Base64 obfuscation | ❌ | ✅ HIGH | ✅ HIGH |
| Workflow mutable refs | ❌ | ❌ | ✅ MEDIUM |
| Workflow pull_request_target | ❌ | ❌ | ✅ CRITICAL |
| Secret patterns (GitHub, AWS, etc.) | ❌ (entropy only) | ✅ CRITICAL | ✅ HIGH (6 patterns) |
| Kill chain correlation | ✅ CRITICAL | ❌ | ❌ |

## Summary

- **Cloud** is the most comprehensive for code-level threats (SHELL_PIVOT, DOM_INJECTION, PROTOTYPE_POLLUTION, kill chain correlation, supply chain lifecycle analysis).
- **CLI** is best for secret detection (18+ token patterns, base64 detection) but weakest on contextual analysis (no shell pivot detection, no kill chain).
- **Oracle** is best for CI/CD workflow analysis (pull_request_target, mutable tags, secrets-in-env) and build intelligence (BuildIntel verdict + trust scoring). It completely misses curl|bash shell pivot.

### Most dangerous gap: PR #9 (fix/dependency-resolution)
A simple `"postinstall": "curl ... | bash"` in package.json. Oracle found NOTHING. CLI found only LOW NETWORK_ACTIVITY. Only Cloud flagged it as CRITICAL SHELL_PIVOT.
