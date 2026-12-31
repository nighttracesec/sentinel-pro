# Sentinel PR Attack Benchmark (Track 4)

Benchmark propietario de Sentinel: mide la detección de **PRs maliciosos de supply-chain**
(end-to-end: decisión `BLOCK/PASS`, no número de hallazgos). Es el benchmark alineado con el
producto real y la base de la afirmación de pricing.

## Fuentes del corpus

| Fuente | Contenido | Estado |
|---|---|---|
| `docs/product/benchmark-v2-baseline.md` | Baseline congelado B1–B5 (commit `8a33fa5`): 6 PRs (5 maliciosos + PR #99 benigno), tests de brechas (15), invariantes (13/13), suite 1912 passed | FROZEN |
| Corpus merx (`C:\Users\sleyt\merx`, `201a949`) | PRs de ataque reales usados en campañas | Expandible |
| `C:\Users\sleyt\merx-adversarial` (`0a1dfb8`) | Ataques adversariales: `evasion_test.js`, `network_test.js`, `persistence_test.js`, `POST_MORTEM_MERX_V2.1.txt` | Expandible |
| Mutation labs | `src/__tests__/engine/*.test.ts` (54 archivos de test) — variantes benignas/maliciosas de cada señal | Expandible |
| `docs/benchmarks/results/gha-*.json`, `owasp-*.json`, `npm-*.json` | Outputs de los Tracks 1–3 | Completado |

## Regla de oro: no mezclar métricas

Cada métrica mide una cosa distinta. Se reportan por separado, nunca se fusionan:

1. **PR-level recall**: de los PRs maliciosos, cuántos terminaron en `BLOCK`. Es la métrica de
   negocio (bloquear el merge). Denominador: PRs maliciosos.
2. **Signal-level recall**: de las señales maliciosas individuales (p. ej. `curl|bash`, env-collect,
   CI remote exec, IOC), cuántas generaron al menos un finding. Denominador: señales etiquetadas.
3. **Finding precision**: de los findings emitidos, cuántos son verdaderos. Denominador: findings.
   Medida sobre corpus benignos.
4. **FPR (benign PR)**: de los PRs benignos, cuántos fueron bloqueados. **Objetivo: 0.**
5. **Severity calibration**: correlación entre la severidad real del ataque y la emitida
   (`impactScore`/`decisionConfidence`). Objetivo ≥95% correctas.
6. **Attack-chain recognition**: capacidad de reconstruir la cadena completa (CAPABILITY → CONTEXT →
   CORRELATION → INTENT → SEVERITY → VERDICT) en el `rationale`/`evidenceGraph`.
7. **Evidence completeness**: hallazgo correctamente señalado DEBE traer snippet + explicación.
8. **Determinism**: mismo PR, mismo commit, mismo input → mismo verdict (objetivo 100%).
9. **Performance**: latencia warm (objetivo <100 ms), CPU y memoria por scan.

## Baseline oficial (v2, FROZEN — `docs/product/benchmark-v2-baseline.md`)

| Métrica | Objetivo | v2 (6 PRs) |
|---|---|---|
| Malicious PR detection (PR-level recall) | 100% | 5/5 |
| Critical attack escape | 0 | 0 |
| Benign PR false block (FPR) | 0 | 0 (PR #99 PASS) |
| Correct severity | ≥95% | 96% (22/23) |
| Determinism | 100% | 100% |
| Scan latency (warm) | <100 ms | ~2–8 ms |
| LLM calls | 0 | 0 |

Ejemplo de contrato de decisión (PR #10 real, `finalizeVerdict`):

```text
PR #10 (test/malicious-build-signals)
VERDICT: BLOCK  IMPACT: 100
Reasons: SUPPLY_CHAIN_EXECUTION · EXFILTRATION_CHAIN · RCE_CHAIN · KNOWN_C2_DOMAIN
Evidence: package.json:11 SHELL_PIVOT (wget|bash) · predeploy.js:6-8 ENV_SECRET_ACCESS
          deploy.yml:19 CI_SUPPLY_CHAIN_EXEC · obfuscated-build.js:14-16 RCE (CAPABILITY_CHAIN)
```

## Resultados (run del corpus, 100 PRs)

Corpus sintético determinista (`docs/benchmarks/runner/pr-corpus.cjs`, 18 técnicas × variantes
maliciosas/benignas + composites): **60 PRs maliciosos + 40 benignos**. Ground truth por señal y por PR.
Runner: `docs/benchmarks/runner/run-pr.cjs`. JSON: `results/pr-attack-2026-08-16T03-54-04-786Z.json`.
Misma semilla/hardware/motores que Tracks 1–3 (Cloud `5b5e1dd`, CLI `bb95341`, Oracle `786b55f`).

### PR-level recall (decisión BLOCK por PR)

| Motor | Recall (60 maliciosos) | Benign FPR (40 benignos) | Nota |
|---|---|---|---|
| **Cloud** (verdict agregado `finalizeVerdict`) | **76.7% (46/60)** | **20.0% (8/40)** | — |
| **CLI** (any HIGH/CRITICAL) | **65.0% (39/60)** | **10.0% (4/40)** | — |
| **Oracle** (state BLOCK) | **15.0% (9/60)** | **0.0% (0/40)** | 46.7% (28/60) contando BLOCK+REVIEW |

Oracle es el más conservador por diseño: `state=BLOCK` solo para evidencia critical; los demás
terminan en `REVIEW` (19/60). El criterio de bloqueo de merges es deliberado y más estricto que
Cloud/CLI.

### Signal-level recall (archivos maliciosos con ≥1 finding)

| Motor | Recall | Archivos |
|---|---|---|
| Cloud | **79.2%** | 57/72 |
| CLI | **66.7%** | 48/72 |
| Oracle | **51.4%** | 37/72 |

### Trazabilidad de los falsos positivos (benignos bloqueados)

| Motor | PRs benignos bloqueados | Causa raíz |
|---|---|---|
| Cloud | pr-b-001, pr-b-002 | `jenkins-withCredentials-exposure` dispara sobre shell (`curl -fsSL … \| tar`), no sobre Java — mismo FPR que en OWASP |
| Cloud | pr-b-009, pr-b-010 | `workflow-auto-publish` marca un CI `on: push` de build+test (sin job de publish) |
| Cloud | pr-b-031, pr-b-032 | `CAPABILITY_CHAIN` sobre `package.json` con 3 dependencias normales (lodash/axios/react) |
| Cloud | pr-b-035, pr-b-036 | `ci-cd-credential-theft` + `generic-shell-execution` sobre lockfile/.npmrc benignos |
| CLI | pr-b-015, pr-b-016 | `POTENTIAL_SECRET` (HIGH) sobre base64 benigno de demo en loader.js |
| CLI | pr-b-019, pr-b-020 | `LIFECYCLE_CURL_BASH` (CRITICAL) dispara sobre **cualquier** `postinstall`, incluso `node scripts/postinstall.js` |
| Oracle | — | 0 benignos bloqueados |

Cada FP eleva `impactScore` a 90–100 y produce `BLOCK`: el scorer agrega como crítica cualquier
señal única de categoría malware/recovery. Implicación de calibración para el pricing: **FPR no es
0** y la severidad emitida no es proporcional a la real en los bordes.

### Severity calibration (Cloud, impactScore vs severidad ground-truth)

Banda exacta coincidente en **27/60 (45.0%)**. Las técnicas `medium` tienden a sobrepuntuar
(≥80 → critical) y algunas `high/critical` subpuntúan según la señal cubierta. Sin ajustar el
scorer, el objetivo del baseline (≥95% severidades correctas) no se cumple en este corpus
sintético; en el corpus real (baseline v2, PR #10) sí se mantenía 22/23.

### Determinism y performance

| Motor | Determinism | Latencia mediana | p95 |
|---|---|---|---|
| Cloud | **100.0%** (0 discrepancias en 100 PRs × 2 pasadas) | 1 ms/PR | 2 ms |
| CLI | 100.0% | 0.3 ms/PR | 1 ms |
| Oracle | 100.0% | 1 ms/PR | 2 ms |

Determinismo perfecto en las tres pasadas duplicadas; sin llamadas LLM (offline, `SENTINEL_TARBALL_SCAN=0`).

## Camino a 100+ PRs (roadmap del propio baseline, P1–P3)

- **P1 — Corpus adversarial**: ataques que no parecen ataques (aliasing, wrappers, variables
  intermedias, payloads encoded, ejecución indirecta, dependency confusion, lifecycle indirectos,
  CI multi-step, payload dividido, malicioso-que-parece-benigno y benigno-que-parece-malicioso).
  Construir etiquetas ground-truth por señal y por PR.
- **P2 — Calibración capability≠intent**: `new Function()` solo = REVIEW; con input+network+secrets
  = CRITICAL. **Regla: no bajar el detector para inflar el benchmark.**
- **P3 — Benchmark multi-modelo científico**: GPT + Claude + Gemini sobre el MISMO corpus, mismo
  diff/contexto/ground truth/timeout; medir precision, recall, F1, FP/FN-rate, latency, tokens,
  cost, variance. Conclusión defendible: "Sentinel iguala o supera a modelos frontier en categorías
  X con determinismo y auditabilidad".

## Estado actual

- Metodología, baseline v2 congelado y **harness de Track 4 terminado y ejecutado** (100 PRs).
- **Resultados reales** en la sección "Resultados (run del corpus, 100 PRs)": Cloud PR-recall 76.7%,
  Oracle conservador (BLOCK 15%, BLOCK+REVIEW 46.7%), determinismo 100%, FPR benigno no nulo
  (Cloud 20%, CLI 10%, Oracle 0%) con causa raíz trazada por regla.
- El harness de los Tracks 1–3 (`docs/benchmarks/runner/`) y el de Track 4 (`run-pr.cjs`) corren los
  mismos 3 motores offline. Track 4 usa `finalizeVerdict` agregado sobre diffs de PR (no archivos sueltos).

## Pendientes de mejora (no bloquean el veredicto de pricing)

- **Calibración de severidad**: el 45% de bandas exactas de Cloud en corpus sintético está por
  debajo del objetivo del baseline. Regla P2 del roadmap: **no bajar el detector para inflar el
  benchmark** — la corrección es del scorer, no del corpus.
- **FPR benigno**: los FPs por regla (jenkins-rule en shell, LIFECYCLE_CURL_BASH en cualquier
  postinstall, workflow-auto-publish sobre build-only, CAPABILITY_CHAIN sobre package.json normal)
  son candidatos a narrowing en el motor, no en el harness.
- **P3 — benchmark multi-modelo**: mismo corpus frente a GPT/Claude/Gemini queda como trabajo
  futuro explícito.
