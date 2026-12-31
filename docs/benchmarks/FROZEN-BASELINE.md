# Frozen Baseline — Competitive Research Protocol

> Referencia única para cualquier investigación competitiva de Sentinel.
> Congelado: 2026-08-16. No editar sin crear nueva versión.

## Convención de versionado

Cada número en este documento está etiquetado con:

```
[STATE] commit SHA | benchmark | corpus | numerator/denominator | source file | timestamp
```

Donde STATE es uno de:
- **[MEASURED]** — medido directamente con runner offline
- **[CODE-PROVEN]** — demostrado por código o test ejecutado
- **[INFERRED]** — inferencia razonable a partir de datos medidos
- **[UNKNOWN]** — no demostrado, requiere validación

---

## v0 — Benchmark original (pre-fixes)

```
commit:     8a33fa5 (working tree post-fix, baseline v2 congelado)
benchmark:  benchmark-v2-baseline.md
corpus:     6 PRs reales (5 maliciosos + 1 benigno PR#99)
source:     docs/product/benchmark-v2-baseline.md
```

| Métrica | Estado | Valor | Formula |
|---|---|---|---|
| Malicious PR detection | [CODE-PROVEN] | 5/5 = 100% | blocked_malicious / total_malicious |
| Benign PR false block | [CODE-PROVEN] | 0/1 = 0% | blocked_benign / total_benign |
| Correct severity | [CODE-PROVEN] | 22/23 = 95.7% | correct_bands / total_findings |
| Determinism | [CODE-PROVEN] | 100% | matching_runs / total_runs |
| Scan latency (warm) | [MEASURED] | ~2–8 ms | worker scanFile timing |
| LLM calls | [CODE-PROVEN] | 0 | code inspection |

Fixes incluidos en v0 (B1–B5):
- B1: wget\|bash → SHELL_PIVOT [CODE-PROVEN] src/core/engine/pr_scanner_service.ts:950
- B2: env-collect → ENV_SECRET_ACCESS [CODE-PROVEN] worker rules/secrets.yaml
- B3: CI remote-config-exec → CI_SUPPLY_CHAIN_EXEC [CODE-PROVEN] gate .github/(workflows\|actions)
- B4: IOCs de campaña [CODE-PROVEN] packages/worker/core/scanner/threat_intel.js
- B5: github:/direct-git → SUSPICIOUS_DEPENDENCY [CODE-PROVEN] typosquat loop

Suite: 1,912 tests passed [MEASURED] npx vitest run

---

## Estado actual — Benchmark v2 (commits congelados)

```
Cloud worker:  5b5e1dd
CLI:           bb95341
Oracle:        786b55f
hardware:      AMD Ryzen 3 7320U, 7GB RAM, Windows, Node v24.13.1
offline:       SENTINEL_TARBALL_SCAN=0, SENTINEL_CONTENT_INTEL=0
```

---

### Track 1 — OWASP Benchmark v1.2

```
[MEASURED] 2,740 archivos .java
benchmark:  docs/benchmarks/results/owasp-2026-08-16T02-19-43-975Z.json
groundtruth: expectedresults-1.2.csv (test name, category, real vulnerability, CWE)
runner:     docs/benchmarks/runner/run-owasp.cjs
timestamp:  2026-08-16T02:19:43
```

| Motor | TP | FP | FN | TN | Recall | FPR | Score |
|---|---|---|---|---|---|---|---|
| Cloud | 1,336 | 1,259 | 79 | 66 | 94.4% | 95.0% | 0 |
| CLI | 0 | 0 | 1,415 | 1,325 | 0% | 0% | 0 |
| Oracle | 93 | 95 | 1,322 | 1,230 | 6.6% | 7.2% | 0 |

Causa raíz:
- Cloud: jenkins-withCredentials-exposure matchea .println() en Java → FPR≈TPR
- CLI: lookbehind (?<!\.)\bexec\b excluye Runtime.exec() → 0 detecciones
- Oracle: solo cubre cmdi (93 TP), 10/11 categorías = 0

Competidores (paper OWASP, misma versión benchmark):
- Semgrep OSS: TPR 88.3% Java, 70.6% JVM [INFERRED del paper]
- CodeQL: TPR 100% Java, 57.9% JVM, FPR 57.9% JVM [INFERRED del paper]

---

### Track 2 — GitHub Actions Security

```
[MEASURED] 2,722 workflows (.yml + .yaml)
paper:      arXiv:2601.14455v2
benchmark:  docs/benchmarks/results/gha-2026-08-16T02-01-47-985Z.json
runner:     docs/benchmarks/runner/run-gha.cjs
timestamp:  2026-08-16T02:01:47
```

| Motor | Scanned | WF con alertas | Total findings | Latencia mediana | p95 |
|---|---|---|---|---|---|
| Cloud | 2,722 | 1,664 (61.1%) | 11,174 | 1.332 ms | 5.39 ms |
| CLI | 2,722 | 1,742 (64.0%) | 7,753 | 0.599 ms | 3.33 ms |
| Oracle | 2,722 | 2,060 (75.7%) | 7,767 | 0.574 ms | 2.03 ms |

Distribución por weakness category:

| Category | Cloud findings (wf) | CLI findings (wf) | Oracle findings (wf) | zizmor findings (wf) |
|---|---|---|---|---|
| SEW (Secrets) | 7,463 (1,397) | 47 (28) | 62 (62) | 89 (48) |
| IW (Injection) | 1,582 (439) | 133 (95) | 0 | 1,778 (432) |
| CFW (Control Flow) | 720 (230) | 1,167 (577) | 0 | 0 |
| EPW (Env Permission) | 0 | 307 (280) | 0 | 2,296 (1,046) |
| PTW (Privileged Trigger) | 0 | 309 (205) | 0 | 196 (184) |
| UDW (Unsanitized Data) | 0 | 0 | 7,579 (2,023) | 2,003 (959) |
| GRCW (GitHub Runner) | 75 (47) | 0 | 0 | 0 |
| KVCW (Known Vuln) | 4 (2) | 0 | 0 | 0 |
| HGW (Hardening Gap) | 0 | 7 (7) | 0 | 8 (8) |
| AIW (Artifact Integrity) | 0 | 0 | 0 | 3,620 (1,969) |

Competidores (paper GHA, mismo corpus 2,722):
- zizmor: mediana 128.6 ms/wf [MEASURED paper]
- actionlint: 266.4 ms/wf [MEASURED paper]
- semgrep: 13,663 ms/wf [MEASURED paper]

---

### Track 3 — NPM Malicious Package Study

```
[MEASURED] 602 paquetes maliciosos + 32 benignos curados
paper:      NPM Malicious Package Study 2025
benchmark:  docs/benchmarks/results/npm-2026-08-16T03-18-01-020Z.json
source:     zip anotaciones (87.9MB, MD5 be67198a63e059ec7a123c356784db6f)
runner:     docs/benchmarks/runner/run-npm.cjs
timestamp:  2026-08-16T03:18:01
```

**Recall malicioso:**

| Motor | Detected | Total | Recall |
|---|---|---|---|
| Cloud | 529 | 602 | 87.9% |
| CLI | 500 | 602 | 83.1% |
| Oracle | 527 | 602 | 87.5% |

**FPR benigno (32 paquetes populares curados):**

| Motor | FP any | FPR any | FP high+ | FPR high+ |
|---|---|---|---|---|
| Cloud | 28/32 | 87.5% | 27/32 | 84.4% |
| CLI | 21/32 | 65.6% | 10/32 | 31.3% |
| Oracle | 26/32 | 81.3% | 15/32 | 46.9% |

Competidores (paper NPM, mismo set 602 maliciosos):
- packj_static: 96.2% [MEASURED paper]
- packj_trace: 92.3% [MEASURED paper]
- ossgadget: 89.7% [MEASURED paper]
- GENIE: 6.6% [MEASURED paper]
- GuardDog: 0.0% [MEASURED paper]

Limitación metodológica: la lista benigna del paper eran paquetes poco conocidos (mayoría 404).
La lista curada de 32 usa paquetes populares reales — más representativa pero no directamente
comparable con el paper (el paper no reporta FPR sobre paquetes populares).

---

### Track 4 — PR Attack Benchmark

```
[MEASURED] 100 PRs sintéticos deterministas (60 maliciosos + 40 benignos)
corpus:     docs/benchmarks/runner/pr-corpus.cjs (18 técnicas, RNG determinista)
benchmark:  docs/benchmarks/results/pr-attack-2026-08-16T03-54-04-786Z.json
runner:     docs/benchmarks/runner/run-pr.cjs
timestamp:  2026-08-16T03:54:04
```

**PR-level decision quality:**

| Motor | BLOCK recall | BLOCK FPR | BLOCK+REVIEW recall |
|---|---|---|---|
| Cloud (finalizeVerdict) | 46/60 = 76.7% | 8/40 = 20.0% | — |
| CLI (any HIGH/CRITICAL) | 39/60 = 65.0% | 4/40 = 10.0% | — |
| Oracle (state=BLOCK) | 9/60 = 15.0% | 0/40 = 0% | 28/60 = 46.7% |

**Signal-level recall (archivos con >=1 finding):**

| Motor | Hit | Total | Recall |
|---|---|---|---|
| Cloud | 57 | 72 | 79.2% |
| CLI | 48 | 72 | 66.7% |
| Oracle | 37 | 72 | 51.4% |

**Severity calibration:**

| Métrica | Valor |
|---|---|
| Exact band match | 27/60 = 45.0% |
| Cloud over-severity (medium→critical) | ~20 techniques |
| Cloud under-severity (high→lower band) | ~13 techniques |

**Determinism:** 100% (0/100 PRs con discrepancia en 2 pasadas dobles)

**Latencia por PR:**

| Motor | Mediana | p95 | p99 |
|---|---|---|---|
| Cloud | 1 ms | 2 ms | 2 ms |
| CLI | 0.3 ms | 1 ms | 1 ms |
| Oracle | 1 ms | 2 ms | 15 ms |

**Técnicas missed por motor:**

Cloud (22/60 missed = 7 técnicas completas + 1 composite):
1. dynamic-eval-remote (3/3): eval(fetch(url)) — sin AST para eval+fetch remoto
2. obfuscated-payload (3/3): atob()+exec() — obfuscación no detectada
3. c2-domain-io (3/3): dominio C2 en config — threat intel offline
4. powershell-encoded (3/3): Invoke-Expression en .ps1 — sin coverage PowerShell
5. form-grabber (3/3): addEventListener('submit') — client-side exfil
6. dependency-typosquat (3/3): package.json deps typosquat — sin detección
7. lockfile-poison (3/3): lockfile integrity — sin regla

CLI (25/60 missed = 8 técnicas completas + 1 composite):
Todas las anteriores más: env-secret-collection, registry-override, token-exposure

Oracle (32/60 missed = la mayoría):
Solo detecta: shell-pivot, ci-supply-chain-exec, ci-write-all, ci-pr-target-token, postinstall-lifecycle, registry-override parcial, obfuscated-payload, download-and-exec, workflow-self-modification

**False positives benignos (FP traceability):**

| Motor | PR benignos | Regla FP | Causa |
|---|---|---|---|
| Cloud | pr-b-001,002 | jenkins-withCredentials-exposure | Matchea shell, no Java |
| Cloud | pr-b-009,010 | workflow-auto-publish | Marca build-only como auto-publish |
| Cloud | pr-b-031,032 | CAPABILITY_CHAIN | package.json con 3 deps normales |
| Cloud | pr-b-035,036 | ci-cd-credential-theft + generic-shell-execution | lockfile/.npmrc benignos |
| CLI | pr-b-015,016 | POTENTIAL_SECRET | Base64 benigno de demo |
| CLI | pr-b-019,020 | LIFECYCLE_CURL_BASH | Cualquier postinstall (aún node scripts/postinstall.js) |
| Oracle | — | — | 0 FPs |

---

## Métricas clave para referencia inmediata

### BLOCK Decision Quality (la métrica empresarial más importante)

```
BLOCK precision    = TP_BLOCK / (TP_BLOCK + FP_BLOCK)
BLOCK recall       = TP_BLOCK / total_malicious
BLOCK FPR          = FP_BLOCK / total_benign
REVIEW recall      = (TP_BLOCK + TP_REVIEW) / total_malicious
PASS FN rate       = FN_PASS / total_malicious
```

**Calculadas (Track 4):**

| Motor | BLOCK precision | BLOCK recall | BLOCK FPR | REVIEW recall | PASS FN |
|---|---|---|---|---|---|
| Cloud | 46/(46+8) = **85.2%** | 76.7% | 20.0% | 76.7% | 23.3% |
| CLI | 39/(39+4) = **90.7%** | 65.0% | 10.0% | 65.0% | 35.0% |
| Oracle | 9/(9+0) = **100%** | 15.0% | 0% | 46.7% | 53.3% |

### Security Outcome / Complexity ratio

| Motor | Recall | BLOCK precision | Latencia mediana | Determinism | FPR benigno |
|---|---|---|---|---|---|
| Cloud | 76.7% | 85.2% | 1 ms | 100% | 20.0% |
| CLI | 65.0% | 90.7% | 0.3 ms | 100% | 10.0% |
| Oracle | 15.0% (46.7% B+R) | 100% | 1 ms | 100% | 0% |

---

## Gaps confirmados (estado actual post-fixes, v2)

### Tier 0 — BLOQUEANTE para enterprise

1. **NPM benign FPR high+: 84.4%** (Cloud), 46.9% (Oracle), 31.3% (CLI)
   - Bloquea lodash, react, axios, webpack, express
   - [MEASURED] npm-2026-08-16T03-18-01-020Z.json

2. **PR BLOCK FPR: 20%** (Cloud), 10% (CLI)
   - 8/40 benignos terminan en BLOCK
   - [MEASURED] pr-attack-2026-08-16T03-54-04-786Z.json

3. **BLOCK precision: 85.2%** (Cloud)
   - 1 de cada ~7 BLOCKs es falso positivo
   - [MEASURED] calculado del PR track

4. **Severity exact: 45%**
   - Baseline v2 tenía 96% (6 PRs) → degrada a 45% (60 PRs)
   - [MEASURED] pr-attack-2026-08-16T03-54-04-786Z.json

### Tier 1 — CRÍTICO (0% cobertura)

5. **PowerShell**: Cloud/CLI/Oracle no detectan encoded commands
   - 3/3 missed en Track 4 [MEASURED]

6. **Lockfile poisoning**: 0/3 detectado en todos los motores
   - [MEASURED]

7. **Dependency typosquatting**: Cloud 0/3, CLI 0/3, Oracle 0/3
   - [MEASURED]

8. **Form-grabber (client-side exfil)**: 0/3 en Cloud
   - [MEASURED]

9. **Dynamic eval remoto**: 0/3 en Cloud
   - [MEASURED]

10. **Obfuscated payload**: 0/3 en Cloud
    - [MEASURED]

11. **C2 domain detection**: 0/3 en Cloud
    - [MEASURED]

### Tier 2 — ALTO (cobertura parcial o no testeada)

12. **Python supply chain**: 0 cobertura [UNKNOWN — no testeado]
13. **Go modules**: 0 cobertura [UNKNOWN]
14. **Rust crates**: 0 cobertura [UNKNOWN]
15. **Docker/containers**: 0 cobertura [UNKNOWN]
16. **Registry override (.npmrc)**: CLI 0/3 [MEASURED]
17. **Token exposure**: CLI 0/3 [MEASURED]
18. **Env secret collection**: CLI 0/3 [MEASURED]
19. **Runtime/dynamic analysis**: 0 (Sentinel es 100% estático) [CODE-PROVEN]
20. **Historical/reputation context**: capacidad existe en código, NO testeada [UNKNOWN]

### Tier 3 — GHA coverage gaps

21. **CLI pierde vs zizmor en EPW** (307 vs 2,296 findings) [MEASURED]
22. **CLI pierde vs zizmor en PTW** (309 vs 196 workflows) [MEASURED]
23. **Cloud 0 en AIW** (artifact integrity) [MEASURED]

---

## Qué NO tocar

- `@sentinel/core-scanner`: production freeze [CODE-PROVEN — AGENTS.md]
- Las mejoras deben ir en: `packages/worker/core/scanner` (Cloud), `src/core/lite` (CLI), `packages/oracle/` (Oracle)

---

## Competidores — tabla consolidada

| Herramienta | Track | Corpus | Métrica | Result | Sentinel | Nota de fairness |
|---|---|---|---|---|---|---|
| Semgrep OSS | OWASP | 2,740 Java | TPR Java | 88.3% | 94.4% (pero FPR 95%) | Sentinel gana recall pero FPR lo invalida |
| CodeQL | OWASP | 2,740 Java | TPR Java | 100% | 94.4% | CodeQL gana; ambos con FPR alto |
| CodeQL | OWASP | 2,740 JVM | TPR+FPR | 57.9%/57.9% | 94.4%/95.0% | Sentinel peor FPR |
| zizmor | GHA | 2,722 wf | Latencia med | 128.6 ms | 1.3 ms | 100× más rápido |
| actionlint | GHA | 2,722 wf | Latencia med | 266.4 ms | 0.6 ms | 400× más rápido |
| semgrep | GHA | 2,722 wf | Latencia med | 13,663 ms | 1.3 ms | 10,000× más rápido |
| packj_static | NPM | 602 | Recall | 96.2% | 87.9% | packj gana ~8pp |
| packj_trace | NPM | 602 | Recall | 92.3% | 87.9% | packj gana ~4pp |
| ossgadget | NPM | 602 | Recall | 89.7% | 87.9% | casi empate (~2pp) |
| GENIE | NPM | 602 | Recall | 6.6% | 87.9% | Sentinel gana ampliamente |
| GuardDog | NPM | 602 | Recall | 0.0% | 87.9% | Sentinel gana ampliamente |
| Ninguno | PR Attack | 100 PRs | — | — | 76.7% BLOCK | Corpus propio, sin comparación externa |

---

## Archivos de referencia

```
docs/benchmarks/
  FROZEN-BASELINE.md                    <- este documento
  COMPETITIVE-RESEARCH-PROTOCOL.md      <- protocolo + prompts para Claude/Codex/Gemini
  results/
    owasp-2026-08-16T02-19-43-975Z.json <- Track 1 canónico
    gha-2026-08-16T02-01-47-985Z.json   <- Track 2 canónico
    npm-2026-08-16T03-18-01-020Z.json   <- Track 3 canónico
    pr-attack-2026-08-16T03-54-04-786Z.json <- Track 4 canónico
  runner/
    pr-corpus.cjs                       <- generador corpus PR (RNG determinista)
    run-pr.cjs                          <- runner Track 4
    engines.cjs                         <- carga 3 motores offline
docs/product/
  benchmark-v2-baseline.md              <- baseline v2 FROZEN (6 PRs, post B1-B5)
  pricing-manifesto-factcheck.md        <- fact-check 8 claims
  pricing-evidence.md                   <- veredicto pricing
```
