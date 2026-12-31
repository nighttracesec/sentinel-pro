# Metodología común de benchmarks

Cómo se corren, cómo se puntúan y qué se declara en cada benchmark de Sentinel.
Todo resultado vive en `docs/benchmarks/results/*.json` y su lectura humana en `docs/benchmarks/*.md`.

## Productos evaluados (mismos 3 en todos los tracks)

| Nombre | Implementación | Modo |
|---|---|---|
| Sentinel Cloud | `packages/worker/core/scanner/index.js` (commit `5b5e1dd`) — `scanFile` + `finalizeVerdict` | local, sin red |
| Sentinel CLI | `sentinel-cli/dist/core/lite/lite_scanner.js` (commit `bb95341`) — LiteScanner `scanFileContent` | sin Vault (stub) |
| Sentinel Oracle | `sentinel-oracle/dist/scanner/index.js` (commit `786b55f`) — `scanPRFiles` | offline: `SENTINEL_TARBALL_SCAN=0`, `SENTINEL_CONTENT_INTEL=0` |

Oracle se fuerza offline para que la comparación sea determinista y sin red/SQLite. Con esas
variables, Oracle no analiza lifecycle de package.json vía tarball (limitación documentada en
cada doc). El harness vive en `docs/benchmarks/runner/engines.cjs`.

## Reglas de reproducibilidad

Todo JSON y todo doc debe declarar:

1. Fecha y hora del run (UTC, ISO).
2. Versión exacta de cada motor (commit SHA).
3. Corpus y versión (incluye hash del corpus cuando existe).
4. Configuración del motor (modo local/offline, flags).
5. Número de casos escaneados.
6. Hardware (SO, Node, CPU, RAM).
7. Métricas calculadas y su definición.
8. Exclusiones y limitaciones.
9. Script que lo generó.

No se modifican los corpus en beneficio de Sentinel. Si un cambio de reglas altera resultados de
un benchmark, el cambio se registra y se re-corre el benchmark completo.

## Definiciones de métricas

- **TP/FP/FN/TN**: caso vulnerable señalado / benigno señalado / vulnerable no señalado /
  benigno no señalado.
- **TPR (recall)** = TP / (TP+FN). **FPR** = FP / (FP+TN). **Precision** = TP / (TP+FP).
  **F1** = 2·P·R/(P+R). **Accuracy** = (TP+TN)/total.
- **OWASP Benchmark Score** = (TPR − FPR) × 100, clamp 0–100.
- **Latencia**: mediana/p95/p99 de ms por unidad escaneada.
- **PR-level vs signal-level vs finding metrics**: se definen en el Track 4 y nunca se mezclan.

## Cobertura de cada track

| Track | Corpus | Unidad | Métricas principales | Estado |
|---|---|---|---|---|
| 1. OWASP Benchmark v1.2 | 2,740 casos Java | archivo | TPR/FPR/Precision/F1/Score | completado |
| 2. GitHub Actions Security | 2,722 workflows | workflow | conteos por debilidad, workflows afectados, latencia | completado |
| 3. NPM Malicious Package Study | 602 maliciosos anotados + 32 benignos | paquete | recall malicioso, FPR benigno, comparación con 5 tools | completado |
| 4. Sentinel PR Attack Benchmark | PRs propios (v2 baseline + adversarial) | PR | PR-level recall, FPR, severidad, determinismo | metodología; expansión pendiente |

## Limitaciones globales

- Los tres motores son de análisis estático local; los números no miden la parte de red/LLM que el
  producto Cloud tiene en producción (no usada en estos runs).
- OWASP es un corpus Java; Sentinel no es SAST Java (ver doc Track 1).
- Los corpus de GHA/NPM del paper se escanearon en subconjuntos documentados; no son la muestra
  completa del paper salvo que se indique.
- Hardware: esta máquina (Ryzen 3 7320U / 7 GB) difiere del hardware de los papers (Ubuntu/Xeon);
  las comparaciones de latencia son indicativas.
