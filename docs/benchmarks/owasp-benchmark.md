# OWASP Benchmark v1.2 (Track 1)

Evaluación de los tres productos de Sentinel contra el corpus **OWASP Benchmark v1.2** (2,740
casos Java). Resultado principal: **ninguno de los tres productos es un SAST de Java** y el
puntaje global refleja eso, no una falla de reglas que el producto reclame soportar.

## Reproducibilidad

| Campo | Valor |
|---|---|
| Fecha | 2026-08-16 |
| Corpus | OWASP-Benchmark/BenchmarkJava (HEAD), sparse checkout de `src/main/java/org/owasp/benchmark/testcode/` |
| Ground truth | `expectedresults-1.2.csv` (test name, category, real vulnerability, cwe) |
| Casos | 2,740 (11 categorías: cmdi, crypto, hash, ldapi, pathtraver, securecookie, sqli, trustbound, weakrand, xpathi, xss) |
| Sentinel Cloud | commit `5b5e1dd`, `packages/worker/core/scanner/index.js`, modo local, offline |
| Sentinel CLI | commit `bb95341`, `dist/core/lite/lite_scanner.js` (LiteScanner), sin Vault |
| Sentinel Oracle | commit `786b55f`, `dist/scanner/index.js`, `SENTINEL_TARBALL_SCAN=0` + `SENTINEL_CONTENT_INTEL=0` |
| Runtime | Node v24.13.1, win32 x64, AMD Ryzen 3 7320U, 7 GB RAM |
| Generado por | `docs/benchmarks/runner/run-owasp.cjs` |
| Resultado JSON | `results/owasp-2026-08-16T02-19-43-975Z.json` |

## Metodología

- Un test = un archivo Java con una única CWE intencional. El motor "detecta" el caso si emite
  al menos un hallazgo sobre ese archivo (scoring a nivel de archivo, el estándar del Benchmark).
- TP = caso vulnerable señalado; FP = caso benigno señalado; Score = (TPR − FPR) × 100, clamp 0–100.
- **Limitación documentada**: los hallazgos de Sentinel no llevan CWE, por lo que no es posible el
  matching CWE-a-CWE; solo archivo-a-archivo.
- No se intenta "soportar" categorías: si el motor no emite hallazgos en una categoría, se reporta
  como no soportada, nunca se inventa un hallazgo.

## Resultados agregados (2,740 casos)

| Motor | Casos señalados | TPR (recall) | FPR | Precision | F1 | Score OWASP |
|---|---|---|---|---|---|---|
| Cloud | 2,595 (95%) | 94.4% | 95.0% | 51.5% | 66.6 | **0** |
| CLI | 0 | 0% | 0% | n/a | n/a | **0** |
| Oracle | 188 (7%) | 6.6% | ~7% | 49.5% | 11.6 | **0** |

## Por categoría

| Categoría | Casos | Cloud (TP/FP/FN/TN) | CLI | Oracle |
|---|---|---|---|---|
| Command Injection | 251 | 126/125/0/0 | 0 en todas | 93/95/33/30 |
| Crypto | 246 | 130/116/0/0 | 0 en todas | 0 en todas |
| Hash | 236 | 129/107/0/0 | 0 | 0 |
| LDAP Injection | 59 | 27/32/0/0 | 0 | 0 |
| Path Traversal | 268 | 133/135/0/0 | 0 | 0 |
| Secure Cookie | 67 | 36/31/0/0 | 0 | 0 |
| SQL Injection | 504 | 272/232/0/0 | 0 | 0 |
| Trust Boundary | 126 | 83/43/0/0 | 0 | 0 |
| Weak Randomness | 493 | 218/275/0/0 | 0 | 0 |
| XPath Injection | 35 | 15/20/0/0 | 0 | 0 |
| XSS | 455 | 167/143/79/66 | 0 | 0 |

## Por qué el resultado es 0 — y qué significa honestamente

1. **Sin reglas Java en ninguno de los tres motores** (los rule packs cubren JS/TS, shell, CI/CD y
   supply chain). La categoría "soportada" real para estos productos no existe en este corpus.
2. **Cloud obtiene ~95% de señalización por un falso positivo transversal**: la regla
   `jenkins-withCredentials-exposure` matchea `.println(` en código Java (la misma regla que
   detecta `println` dentro de `withCredentials` en Jenkinsfiles). En el corpus OWASP esa regla
   dispara en prácticamente todos los archivos, llevando TPR≈1 pero FPR≈1 → Score 0.
   Verificación: `BenchmarkTest00001.java` → 3/3 alertas `jenkins-withCredentials-exposure`.
3. **CLI da 0 en Java**: sus reglas con lookbehind (p. ej. `(?<!\.)\bexec\b`) excluyen
   `Runtime.getRuntime().exec(...)` — diseñadas para JS/TS, no para Java.
4. **Oracle detecta algo de Command Injection** (93 TP, recall 73.8% en cmdi) con sus reglas
   genéricas de `exec`/`ProcessBuilder`, pero también 95 FP → Score 0.

### Referencia: resultados publicados del mismo corpus (KULVEX, abril 2026)

| Herramienta | Recall | Precision | F1 |
|---|---|---|---|
| Semgrep OSS | 88.3% | 70.6% | 0.785 |
| CodeQL | 100% | 57.9% | 0.733 |
| Semgrep Pro | 89.3% | 57.6% | 0.700 |
| KCode | 100% | 52.3% | 0.687 |

## Conclusión

El OWASP Benchmark v1.2 **no mide lo que Sentinel vende** (análisis de PRs en JS/TS,
seguridad de supply chain y hardening de CI/CD). Se incluye por transparencia y para no afirmar
nunca un puntaje OWASP que el producto no puede sostener. La única afirmación de marketing
defendible sobre este corpus es que **no se reporta soporte para SAST Java**.

## Corrección de FPR (2026-10-15)

La prosa histórica aproximaba el FPR de Cloud en ~93%. Recalculado desde el artefacto
`results/owasp-2026-08-16T02-19-43-975Z.json`: FP=1,259 y TN=66, así que
`FPR = FP / (FP + TN) = 1,259 / 1,325 = 95.019%` (95.0% redondeado). Los otros valores
reportados para Cloud son TP=1,336, FN=79, precision=51.484%, recall=94.417% y score=0.
El JSON histórico se conserva sin cambios; esta sección corrige solo el informe derivado.
