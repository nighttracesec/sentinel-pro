# SNAPSHOT: Pre-Unification (pre-unification-v1)

**Date:** 2026-07-30
**Git Tag:** `pre-unification-v1`
**Commit:** `c2c947a854774f8013cdbadf1558643ea4940d01`
**Version:** Engine v2
**Branch:** `main`
**Remote:** `origin https://github.com/javier20dev25/sentinel-cloud.git`

## Estado Actual

### 3 Motores Independientes (NO unificados)

| Motor | Entry Point | Reglas | AST | Taint | Kill Chain | Confidence |
|-------|------------|--------|-----|-------|------------|------------|
| **PRScannerService** | `src/core/engine/pr_scanner_service.ts` | `malware.yaml` propio (18 reglas) + detectores + lib/ | ❌ | ❌ | ✅ | ✅ |
| **packages/worker** | `packages/worker/core/scanner/index.js` | `malware.yaml` propio (18 reglas DIFERENTES) | ✅ 827 líneas | ✅ capability_graph | ❌ | ✅ |
| **LiteScanner (CLI)** | `src/core/lite/lite_scanner.ts` | 22 reglas hardcodeadas | ❌ | ❌ | ❌ | 🟡 simplificado |

### PRScannerService detecta actualmente:
1. UNSAFE_EVAL — CRITICAL risk 9
2. OS_CAPABILITY_IMPORT — MEDIUM risk 4
3. OUTBOUND_NETWORK — MEDIUM risk 5
4. DYNAMIC_REQUIRE — HIGH risk 7
5. PROTOTYPE_POLLUTION — CRITICAL risk 8
6. DESTRUCTIVE_COMMAND — CRITICAL risk 8
7. SHELL_PIVOT — CRITICAL risk 10
8. DOM_XSS — contextual (HIGH/MEDIUM/INFO)
9. OS_COMMAND_EXECUTION — contextual
10. ENV_SECRET_ACCESS — contextual
11. POTENTIAL_HARDCODED_SECRET — HIGH risk 7
12. BEHAVIOR_GRAPH — Adaptive Behavior Graph
13. STAGED_KILL_CHAIN — 3 chains
14. CONTRIBUTOR_ANOMALY — HIGH risk 7
15. Supply chain findings
16. CRITICAL_COMPONENT_TARGET
17. EXPLOITATION_PATH / HYBRID / CUSTOM
18. DISTRIBUTED_RISK_CONCENTRATION
19. UNCERTAINTY_ASSESSMENT

### Lo que packages/worker tiene que PRScannerService NO usa:
- **AST Inspector** (`ast_inspector.js` 827 líneas) — parseo AST completo
- **Capability Graph / Taint** (`capability_graph.js`) — source→transform→sink
- **Semantic Normalizer** (`semantic_normalizer.js`) — constructor chains, globalThis, Reflect
- **Reputation Layer** (`reputation_layer.js`) — homoglyph detection, typosquatting
- **Threat Memory** (`threat_memory.js`) — memoria temporal de amenazas
- **Correlation Model** (`aggregators/correlation_model.js`)
- **Trust Model** (`aggregators/trust_model.js`)
- **Reglas de malware diferentes** — CI/CD credential theft, conditional activation gates, etc.

### Data Flow Problemático
- `ExecutiveReportBuilder` trunca findings a 8 en `level3.samples` (`report_builder.ts:120`)
- `level1.findingCount` no se persiste en `scanMetadata`
- `data.findings` ignorado para PR scans — siempre usa `level3?.samples`
- `ForensicEvent.metadata` no declara `enhanced` explícitamente

### Producción (Vercel)
- Deploy automático via GitHub Actions CI/CD
- Último deploy: después de commit `c2c947a`
- Cache de scans con TTL 24h
- Datos de PR tienen TTL (política de privacidad: no retener datos de cliente)

### Oracle (separado)
- `C:\Users\sleyt\sentinel-oracle` — repositorio independiente
- No se va a unificar — se mantiene diferenciado con:
  - Build chain analysis
  - CI workflow intelligence (MAD, campañas, fingerprints)
  - Trust drift detection
  - Infra misconfigs (Docker/K8s/Terraform)
  - AI analysis (Ollama)

## Próximos Pasos (Plan de Unificación)

### Fase 1 — Unificar PRScannerService + packages/worker
- Integrar `ast_inspector.js`, `capability_graph.js`, `semantic_normalizer.js` en el flujo de PRScannerService
- Unificar reglas de `malware.yaml` (fusionar ambos sets, eliminar duplicación)
- NO copiar: Threat Memory (requiere persistencia de datos de cliente), AI analysis

### Fase 2 — Arreglar Data Flow
- Pasar `level1.findingCount` real al frontend
- Opción: expandir `level3.samples` a más de 8 o enviar resumen agregado
- Asegurar que `enhanced` esté tipado en `ForensicEvent.metadata`

### Fase 3 — Cerrar Gaps Reales
- Escape density detector
- Homoglyphs reales (cirílico vs latino, no solo Unicode invisible)
- MITRE ATT&CK mapping en findings

### Lo que NO se va a hacer (por diseño/privacidad/costo):
- ❌ Threat Memory / ataque histórico (privacidad: no queremos datos de cliente)
- ❌ AI analysis (costo operativo)
- ❌ Oracle-specific features (build chain, CI intelligence, trust drift, infra) — se quedan en Oracle
