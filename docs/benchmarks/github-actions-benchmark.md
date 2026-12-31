# GitHub Actions Security Benchmark (Track 2)

Evaluación de los tres productos de Sentinel contra el corpus **GitHub Actions Security**
del paper *"On the Security of GitHub Actions"* (arXiv:2601.14455v2).

## Reproducibilidad

| Campo | Valor |
|---|---|
| Fecha | 2026-08-16 |
| Corpus | `github-actions-security` (dataset/weakness + dataset/workflows), 2,722 workflows |
| Fuente del paper | arXiv:2601.14455v2 (10 debilidades: AIW, CFW, EPW, GRCW, HGW, IW, KVCW, PTW, SEW, UDW) |
| Sentinel Cloud | commit `5b5e1dd`, `packages/worker/core/scanner/index.js`, modo local, offline |
| Sentinel CLI | commit `bb95341`, `dist/core/lite/lite_scanner.js` (LiteScanner), sin Vault |
| Sentinel Oracle | commit `786b55f`, `dist/scanner/index.js`, `SENTINEL_TARBALL_SCAN=0` + `SENTINEL_CONTENT_INTEL=0` |
| Runtime | Node v24.13.1, win32 x64, AMD Ryzen 3 7320U, 7 GB RAM |
| Generado por | `docs/benchmarks/runner/run-gha.cjs` |
| Resultado JSON | `results/gha-2026-08-16T02-01-47-985Z.json` |
| Limitaciones | Latencia del paper medida en Ubuntu 22.04 (Xeon); esta medición en Windows 11 (Ryzen 3). La comparación de latencia es indicativa, no apples-to-apples. Sin ground truth binario por debilidad, por lo que NO se reporta precision/recall. |

## Metodología

- Cada archivo YAML de workflow es una muestra independiente. Un workflow "afectado" por una
  debilidad es aquel con al menos un hallazgo mapeado a esa debilidad.
- El mapeo hallazgo→taxonomía es el de `docs/benchmarks/runner/weakness-map.cjs` (10 claves del
  paper; la clave del paper "privileged-trigger" es su TMW / Trigger Misuse Weakness).
- Los hallazgos sin mapeo se reportan como `other` (p. ej. señales de capacidad genéricas del CLI,
  reglas CI no-GitHub del Cloud) y no se cuentan en ninguna debilidad.
- Sin verificación binaria por workflow, los conteos son **volúmenes de detección**, no
  precision/recall. La comparación con el paper es en volumen de hallazgos y workflows afectados.

## Resultados (2,722 workflows)

| Debilidad | Cloud | Cloud (wf) | CLI | CLI (wf) | Oracle | Oracle (wf) | zizmor | zizmor (wf) |
|---|---|---|---|---|---|---|---|---|
| Artifact Integrity (AIW) | 0 | 0 | 0 | 0 | 0 | 0 | 3,620 | 1,969 |
| Control Flow (CFW) | 720 | 230 | 1,167 | 577 | 0 | 0 | 0 | 0 |
| Excessive Permission (EPW) | 1 | 1 | 307 | 280 | 0 | 0 | 2,296 | 1,046 |
| Runner Compatibility (GRCW) | 75 | 47 | 0 | 0 | 0 | 0 | 0 | 0 |
| Hardening Gap (HGW) | 0 | 0 | 7 | 7 | 0 | 0 | 8 | 8 |
| Injection (IW) | 1,582 | 439 | 133 | 95 | 0 | 0 | 1,778 | 432 |
| Known Vulnerable Component (KVCW) | 4 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| Privileged Trigger (PTW/TMW) | 0 | 0 | 309 | 205 | 0 | 0 | 196 | 184 |
| Secrets Exposure (SEW) | 7,463 | 1,397 | 47 | 28 | 62 | 62 | 89 | 48 |
| Unpinned Dependency (UDW) | 0 | 0 | 0 | 0 | 7,579 | 2,023 | 2,003 | 959 |
| Otros (no mapeados) | 1,329 | 728 | 5,783 | 1,378 | 126 | 102 | — | — |
| **Total hallazgos** | **11,174** | | **7,753** | | **7,767** | | | |
| Workflows con ≥1 hallazgo | 1,664 (61%) | | 1,742 (64%) | | 2,060 (76%) | | | |

## Latencia por workflow (ms)

| Herramienta | mediana | p95 | p99 |
|---|---|---|---|
| Sentinel Cloud | 1.33 | 5.39 | 11.05 |
| Sentinel CLI | 0.60 | 3.33 | 7.92 |
| Sentinel Oracle | 0.57 | 2.03 | 4.73 |
| zizmor (paper, Ubuntu) | 128.6 | 165.3 | — |
| actionlint (paper, Ubuntu) | 266.4 | 292.1 | — |
| semgrep (paper, Ubuntu) | 13,663 | 17,908 | — |

## Lectura honesta

1. **Ningún producto de Sentinel cubre AIW (Artifact Integrity)**: no hay regla de integridad de
   artefactos/cachés en ninguno de los tres motores. Es la brecha de cobertura más clara del corpus.
2. **Oracle es fuerte en UDW**: 7,579 hallazgos en 2,023 workflows vs. 2,003 en 959 de zizmor.
   La regla de Oracle dispara por ref mutable individual (incluye tags con versión como `@v4`);
   la regla `unpinned` de zizmor es más estricta. La cifra NO es comparable 1:1 sin inspección.
3. **Cloud es agresivo en SEW** (7,463): dominado por reglas de credenciales/tokens
   (`ci-cd-credential-theft` 1,239; `workflow-token-not-masked` 733). Incluye reglas de CI que no
   son GitHub (jenkins/gitlab/circleci) que disparan sobre workflows de GitHub por ausencia de
   gating por ruta — comportamiento real del producto, documentado como limitación.
4. **CLI cubre PTW y EPW** (309/205 y 307/280): comparable con zizmor TMW 196/184 y EPW 2,296/1,046
   (zizmor cuenta cada `permissions` problemático; el CLI usa reglas más conservadoras).
5. **CFW del CLI (1,167)** es el conteo más cuestionable: la regla WF-004 incluye un patrón de
   redirección `> ...yaml` que puede dar falsos positivos en pasos `run` que escriben YAML.
   Se reporta el volumen tal cual; no se reclama precisión.
6. **Rendimiento**: los tres motores corren 2-3 órdenes de magnitud más rápido que las herramientas
   del paper sobre el mismo corpus, incluso considerando hardware distinto.
