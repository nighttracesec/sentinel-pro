# Benchmarks de Sentinel

Evidencia reproducible para validar el pricing y el posicionamiento técnico del producto.
Los tres productos (Cloud, CLI, Oracle) se corren como motores locales sin red sobre corpus
públicos y propietarios.

## Resultados principales

| Track | Corpus | Cloud | CLI | Oracle |
|---|---|---|---|---|
| [OWASP Benchmark v1.2](owasp-benchmark.md) | 2,740 casos Java | Score 0 (FPR≈TPR; sin SAST Java) | Score 0 (0 detectados) | Score 0 (cmdi 73.8% recall, FPR 76%) |
| [GitHub Actions Security](github-actions-benchmark.md) | 2,722 workflows | SEW 7,463 (1,397 wf); IW 1,582 (439); lat 1.3 ms | CFW 1,167 (577); PTW 309 (205); EPW 307 (280); lat 0.6 ms | UDW 7,579 (2,023); lat 0.6 ms |
| [NPM Malicious Packages](npm-malware-benchmark.md) | 602 maliciosos + 32 benignos | recall 87.9% · FPR(high+) 84.4% | recall 83.1% · FPR(high+) 31.3% | recall 87.5% · FPR(high+) 46.9% |
| [PR Attack Benchmark](sentinel-pr-benchmark.md) | 100 PRs (60 maliciosos + 40 benignos) | PR-recall 76.7% · FPR 20% · determinism 100% | PR-recall 65.0% · FPR 10% | BLOCK 15% (BLOCK+REVIEW 46.7%) · FPR 0% |

Referencia del paper GHA (mismo corpus): zizmor mediana 128.6 ms/workflow; semgrep 13.6 s. Los
tres motores de Sentinel: 0.57–1.33 ms. Referencia NPM (mismo set malicioso): packj_static 96.2%,
packj_trace 92.3%, ossgadget 89.7%, GENIE 6.6%, GuardDog 0.0%.

## Cómo se corre

```
node docs/benchmarks/runner/run-gha.cjs    [--limit N] [--out FILE]
node docs/benchmarks/runner/run-owasp.cjs  [--limit N] [--out FILE]
node docs/benchmarks/runner/run-npm.cjs    [--benign N] [--out FILE]
node docs/benchmarks/runner/run-pr.cjs     [--out FILE]   (Track 4, corpus sintético determinista)
```

Cada run escribe un JSON reproducible en `docs/benchmarks/results/`. Los docs `.md` citan el JSON
exacto que los respalda.

## Estructura

```
docs/benchmarks/
  README.md                          <- este índice
  FROZEN-BASELINE.md                 <- baseline congelado con trazabilidad por commit/JSON/denominator
  COMPETITIVE-RESEARCH-PROTOCOL.md   <- protocolo de investigación: prompt maestro + 4 agentes
  benchmark-methodology.md           <- metodología común y reglas de reproducibilidad
  owasp-benchmark.md                 <- Track 1
  github-actions-benchmark.md        <- Track 2
  npm-malware-benchmark.md           <- Track 3
  sentinel-pr-benchmark.md           <- Track 4
  runner/
    engines.cjs                      <- carga los 3 motores (offline)
    run-gha.cjs                      <- Track 2
    run-owasp.cjs                    <- Track 1
    run-npm.cjs                      <- Track 3
    run-pr.cjs                       <- Track 4 (runner del corpus de PRs)
    pr-corpus.cjs                    <- corpus sintético determinista (100 PRs, 18 técnicas)
    metric-lib.cjs                   <- métricas (TP/FP/FN/TN, latencias, score)
    weakness-map.cjs                 <- mapeo hallazgo -> taxonomía GHA (10 debilidades)
    smoke-test.cjs                   <- verificación de que los 3 motores corren
  results/                           <- JSONs reproducibles (por run)
```

## Sintetizar

Veredicto de pricing y posicionamiento: `../product/pricing-evidence.md` (resumen ejecutivo de los
4 tracks) y `../product/pricing-manifesto-factcheck.md` (fact-check claim por claim del manifiesto).
Los números de esta carpeta son la evidencia; los números crudos están en `results/`.
