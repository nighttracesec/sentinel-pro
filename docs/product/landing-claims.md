# Landing `/sentinel-cloud` — Claims auditados (claims → evidencia)

> Tabla maestra para la página de producto. Cada claim que GPT quería poner en la landing fue
> auditado contra el código real. `TRUE` se puede publicar tal cual; `FALSE` NO (inventado o
> al revés); `NUANCE` requiere matiz. Fuente primaria: `sentinel-cloud` (branch `main`).

## Claims TRUE (publicables)

| Claim propuesto | Evidencia | Dónde se demuestra |
|---|---|---|
| "Detecta PRs maliciosos determinista: 5/5 del corpus" | PR-recall 100% (engine y worker) | `docs/product/sentinel-vs-frontier-llm-report.md §0.1`; `scripts/validation/dump_findings.ts` |
| "Determinista y reproducible (mismo input → mismo output)" | Sin LLM en el scan; reglas + AST puros | `packages/worker/core/scanner/index.js`; `src/core/engine/pr_scanner_service.ts` |
| "Analiza en ms, sin tokens de IA" | 2–8 ms warm, 0 llamadas LLM en el loop | `benchmark_operational.ts` (perf warm); sin `fetch` a LLM en `index.js` |
| "Se integra en CI vía GitHub App / Check Runs" | Check run posting en el flujo de PR | `src/app/api/` webhook de PR → Check Run |
| "Encuentra kill chains, no reglas sueltas" | `COORDINATED_NETWORK_EXFIL`, `SUPPLY_CHAIN_EXECUTION`, `RCE_CHAIN`, `EXFILTRATION_CHAIN`, `CAPABILITY_CHAIN` | worker `index.js` paso 3; `src/core/engine/kill_chain_builder.ts` |
| "Bloquea a nivel de plan: FREE→403, admin = owner" | Plan gate FREE 403; `isAdmin(email,subjectId)` owner-only | `registry.ts:422-425`; `src/lib/admin.ts:21-33` |
| "Ofusca/redacta secretos en los hallazgos (emails, tokens, IPs)" | `FORBIDDEN_KEYS` + `SECRET_PATTERNS` + `sanitizeDeep` | `src/lib/redaction/` (sanitizer) |
| "Cada análisis es auditable (hash chain de evidencia)" | Audit hash-chain en findings/telemetry | `src/core/engine/` audit + report builder |
| "Guarda contexto completo de cada PR (kill chain)" | Report builder con evidencia + explainability por finding | `src/core/engine/report_builder.ts` |

## Claims FALSE o al revés (NO publicar — corregidos en este batch)

| Claim propuesto | Realidad (v1) | Estado v2 |
|---|---|---|
| "Sentinel detectó el filtrado de env vars que el LLM pasó por alto" | **Al revés**: Sentinel NO lo detectaba (B2); la IA sí lo señaló (PR10-S3) | **CORREGIDO (B2)**: `ENV_SECRET_ACCESS` HIGH r7 |
| "Un LLM equivocó las severidades" | Al revés: Sentinel sobre-bloqueaba #15 (template engine sin red) | Persiste sobre-bloqueo en motor; full-path lo bloquea igualmente como riesgo alto |
| "23 tipos de señales" | Son **23 señales del corpus**, no 23 capacidades del producto | Escribir "23 señales maliciosas del corpus interno" |
| "On-premise / CI con CPU local" | El scan corre en **Railway worker** + **Vercel serverless** (nube) | Corregir copy a "sin coste de tokens, en infraestructura cloud" |
| "No ejecuta código en la nube" | Falso: es un servicio cloud (Vercel + Railway) | Corregir o eliminar |
| "El agente consulta clientes activos/altas/bajas/uso por plan" | `churnedCustomers`/`byPlan` hardcodeados a 0; gateway **no funcional** en producción (token authority en SQLite efímero de Vercel) | No publicar hasta gateway real (`local-db.ts:24-41`) |

## Claims NUANCE (publicar con matiz)

| Claim | Matiz |
|---|---|
| "Recuerda el contexto de cada repo" | Author baseline + threat memory existen, pero la persistencia depende de la DB del plan; el gateway no persiste en FREE |
| "Detecta IOCs y C2" | Seeds offline + overlay dinámico; los dominios de campaña del corpus se añadieron en B4 (v2) al worker y motor; core-scanner queda frozen (§5.2b) |
| "Comparación justa vs LLM" | Se comparan **Security Outcome** (bloqueado/escapado) y **Analyst Experience** (naming) por separado; Sentinel 5/5 bloqueado, 96% señales nombradas en producción |

## Positioning aprobado (para el copy)

> **"Sentinel es el sistema nervioso; la IA es la corteza."** Sentinel reacciona determinista a
> cada PR (ms, 0 tokens, evidencia auditable, gate en CI); la IA razona el intento y la
> severidad sobre la evidencia que Sentinel ya filtró (MCP/Investigation Gateway). No competimos
> con los LLM; los hacemos mejores.
