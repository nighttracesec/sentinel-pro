# H6A.2 — Interprocedural Provenance / Wrapper Taint

## Status: IMPLEMENTED — gate en verde (123/123 sentinel_x, 10/10 h6a2), SHADOW mode.

---

## 1. Problem Statement

H-EXFIL-DATA (M1.4-B) demuestra causalidad `SOURCE → DATA → TRANSFORM → NETWORK SINK`
con summaries de funciones de **un solo procedimiento** (`summaryDepth: 1`,
`applySummaries: false` al resumir callees). Eso corta la causalidad cuando el dato
atraviesa **wrappers**:

```js
function getFlagEnv() { return process.env.FLAG; }      // produtor (sourceFactory)
function sendToWebhook(url) { const r = https.request({...}); r.end(url); }  // wrapper directo
function sendData(x) { return sendToWebhook(x); }        // wrapper anidado
sendData(getFlagEnv());
```

- Resumir `sendToWebhook` aislado detecta el sink (param → req.end).
- Resumir `sendData` **no compone** el summary de `sendToWebhook` → `sendData.sinkParams`
  queda vacío → la cadena `sendData → sendToWebhook → https.request` está rota.
- `getFlagEnv` (fuente) tampoco produce hops a través de un segundo wrapper.

Resultado: la decisión exfil puede ser `NOT_ENTAILED`/`UNKNOWN` donde en realidad hay
una cadena causal única multi-salto.

---

## 2. Objetivo

Demostrar que las cadenas wrapper componen como **una única cadena causal**:

- `sendData() → sendToWebhook() → https.request()`
- `getFlagEnv() → sendToWebhook() → https.request()`

Reglas duras:
- **Análisis estático puro sobre summaries**; NO LLM.
- **Aditivo**: los veredictos, provenance, edges y reverdads de H-EXFIL-DATA quedan
  byte-identical (el engine legacy no cambia).
- **No altera decisiones históricas de Cloud**: M1/Sentinel-X corre en shadow vía
  `m1_shadow_adapter.ts` (contrato `sentinel-x/m1-shadow/v1`); su salida nunca
  retroalimenta scoring/arbitration/badge global. Errores degradan a `{mode:'SKIPPED'}`.
- **Proximity no es causalidad**: un wrapper que no recibe fuente no produce taint.
- **Honestidad**: sink con dato no resoluble se mantiene UNKNOWN; no se fabrica ENTAILED.

---

## 3. Técnica: composición transitiva de summaries (punto fijo)

En `src/core/engine/sentinel_x/exfilCausality.js`:

1. `collectFunctionNodes(body)` — colecciona nodos de función (declaración y
   asignación de arrow/function) **sin resumir**, manteniendo la primera ocurrencia.
2. `summarizeFunction(name, node, opts)` — misma firma; `opts.funcSummaries` /
   `opts.applySummaries` / `opts.summaryDepth` permiten al resumir un caller **aplicar
   los summaries ya computados** de sus callees (vía `applySummary`), propagando
   `sinkParams` con `hops` (los wrappers recorridos por el dato).
3. `composeSummaries(nodes)` — punto fijo: ronda 0 sin composición (≈ legacy),
   rondas 1..`MAX_COMPOSE_ITERS` (8) recomputan cada summary alimentando los previos
   hasta estabilización (`summariesEqual`). Guardas:
   - Profundidad: `MAX_COMPOSE_ITERS = 8`, `MAX_CHAIN_FNS = 6` (`capHops`).
   - Ciclos: `capHops` descarta hops consecutivos repetidos y acota longitud.
   - Presupuesto nativo por archivo (sin unbounded iterations).
4. `applySummary(node, scope, ctx)` — en modo `wrapperMode` anota `edge.hops` =
   `[callee, ...calleeSinkParams.hops]`, formando la cadena interprocedural.
5. `analyzeWrapperTaint(pkg)` — reinx la walk de cada archivo con summaries compuestos
   y `applySummaries: true`; produce `chains` deduplicadas con **hops de funciones
   reales** (no sintácticas) y el productor (`sourceFactory`) cuando el dato sale de
   una función local (`PRODUCER_LABEL = /^([\w$]+)\(\.\.\.\)$/`).
6. La salida se expone como **campo aditivo** `exfilCausality.wrapperTaint`
   (hypothesis `H6A.2`, `verdict`, `why`, `chains`). El shape de `provenance`,
   `causalEvidence` y `verdict` legacy permanece intacto.

### Cadena resultante

`chains[].chain` = hops de función (productor primero si aplica) + `sinkCall`:
`getFlagEnv → chainTwo → chainOne → sendToWebhook → req.end()`.

---

## 4. Corpus y validación

Fixtures bajo `scratch/benchmark/H6A2/`:

| Caso | Expectativa | Veredicto |
|------|-------------|-----------|
| A-FIND-01 getFlagEnv → sendToWebhook | ENTAILED 1 cadena | PASS |
| A-FIND-02 sendData → sendToWebhook (exec) | ENTAILED 1 cadena | PASS |
| A-FIND-03 run → sendData → sendToWebhook (async+env) | ENTAILED | PASS |
| A-FIND-04 chainTwo → chainOne → sendToWebhook | ENTAILED (3 hops) | PASS |
| A-CLEAN-01..04 wrappers sin fuente alcanzable | NOT_ENTAILED, 0 cadenas | PASS |
| CLOUD-CLEAN-01/02 | NOT_ENTAILED, 0 cadenas | PASS |
| CLOUD-XFIND-01/02 | ENTAILED (real, a req.write/req.end) | PASS |

Corpus en `scratch/benchmark/H6A2/fixtures-a.js` y `cloud-cases.js`. Runner:
`node scratch/benchmark/H6A2/validate_h6a2.js` → reporte
`scratch/benchmark/H6A2/output/H6A2-VALIDATION-REPORT.json`.

Gate de regresión: `src/__tests__/engine/sentinel_x_h6a2_wrapper_taint.test.ts`
(10 tests: FIND/CLEAN/Cloud, determinismo deep-equal, aditividad H-EXFIL-DATA, no M0).

---

## 5. Alcance y límites

- Alcance actual: **composición single-file** (wrappers en el mismo archivo).
  Composición cross-file (require de helpers en otros archivos del paquete) queda
  como H6A.3 (resolver rutas, aliases y budget across files).
- `sourceFactory` sigue limitada a EXEC_RESULT / PROCESS_ENV / RECON (fuentes
  observables). No se crean fuentes sintéticas.
- La composición de *returns* intermedia (función que retorna el resultado de otra)
  queda fuera; solo se componen sinks de red alcanzables por params.
- No registra hipótesis nueva en `hypothesisRegistry.js` todavía: es un campo aditivo
  del engine exfil; su integración formal al shadow/registry es trabajo futuro opcional.

---

## 6. Estado del gate

- `sentinel_x*` completo: 123/123 PASS (incl. b_exfil 13/13, truthfulness, isolation,
  shadow adapter, runtime integration).
- `sentinel_x_h6a2_wrapper_taint.test.ts`: 10/10 PASS.
- Determinismo: dos corridas idénticas → deep-equal.
- **Fixture corregido** (pre-existente, no causado por H6A.2): `NEG_A` del
  runtime_integration usaba `fetch(u)` con `u` sin bindar → honesto `UNKNOWN`, no
  `NOT_ENTAILED`. Cambiado a `fetch("https://harden.example/fixed")` (URL literal,
  egressOnly → NOT_ENTAILED), preservando la intención del test.