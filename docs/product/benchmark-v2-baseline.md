# Benchmark v2 — Baseline oficial (FROZEN)

> Estado congelado del batch B1–B5 como referencia oficial para futuras campañas.
> Commit de referencia: `8a33fa5` (+ working tree post-fix). No editar: este documento
> describe el baseline; los cambios de detección van en la roadmap (P1–P3) con su propia
> validación.

## 1. Qué se congeló

| Ítem | Estado | Evidencia |
|---|---|---|
| B1 `wget\|bash` → `SHELL_PIVOT` | FROZEN | `src/core/engine/pr_scanner_service.ts:950` |
| B2 env-collect → `ENV_SECRET_ACCESS` | FROZEN | bloque contextual + worker `rules/secrets.yaml` (`env-secret-collection`) |
| B3 CI remote-config-exec → `CI_SUPPLY_CHAIN_EXEC` | FROZEN | gate `.github/(workflows\|actions)/*.ya?ml` + correlación |
| B4 IOCs de campaña | FROZEN (paths activos) | `packages/worker/core/scanner/threat_intel.js`, `src/core/engine/threat_intel.js`, wiring `index.js` |
| B5 `github:`/direct-git → `SUSPICIOUS_DEPENDENCY` | FROZEN | loop de typosquat |
| Tests de brechas | FROZEN | `src/__tests__/engine/detection_gaps.test.ts` (15 tests) |
| Invariantes del motor | FROZEN | `scripts/validation/invariant_test.ts` (13/13) |
| Suite completa | FROZEN | `npx vitest run` → 1912 passed · `npx tsc --noEmit` limpio |
| Benchmark full-path | FROZEN | `scripts/scan_results/benchmark_fullpath.json` |

## 2. Security Outcome — métrica oficial interna

**Definición**: lo que importa en CI es la decisión `BLOCK/PASS` por PR, no el número de
hallazgos. El path de producción (`scanFile` + `finalizeVerdict`) la emite con
`verdict` + `impactScore` + `rationale` + `evidenceGraph`.

| Métrica | Objetivo | v2 (6 PRs) |
|---|---|---|
| Malicious PR detection | 100% | **5/5** |
| Critical attack escape | 0 | 0 |
| Benign PR false block | ↓ (objetivo 0) | **0** (PR #99 PASS) |
| Correct severity | ≥95% | 96% (22/23) |
| Deterministic repeatability | 100% | 100% |
| Evidence completeness | ≥95% | report builder (snippet + explainability por finding) |
| Scan latency (warm) | <100 ms | ~2–8 ms |
| LLM calls | 0 | 0 |

## 3. Formato de decisión que el producto ya emite (PR #10, real)

El output siguiente no es propuesta: es el contrato de `finalizeVerdict`
(`packages/worker/core/scanner/index.js`) + los findings del corpus:

```text
PR #10 (test/malicious-build-signals)
VERDICT: BLOCK
IMPACT: 100
Reasons: SUPPLY_CHAIN_EXECUTION · EXFILTRATION_CHAIN · RCE_CHAIN · KNOWN_C2_DOMAIN
Evidence:
  package.json:11    SHELL_PIVOT (wget|bash)
  predeploy.js:6-8   ENV_SECRET_ACCESS (env collection)
  deploy.yml:19      CI_SUPPLY_CHAIN_EXEC
  obfuscated-build.js:14-16  RCE server (CAPABILITY_CHAIN)
Decision: BLOCK
```

La cadena de auditoría verificable es el moat (no "tenemos 200 regex").

## 4. Positioning oficial

> Sentinel Cloud consigue cobertura comparable a un análisis de IA de frontera en este
> benchmark, pero lo hace de forma determinista, reproducible, auditable y diseñada para
> bloquear dentro del CI/CD.

Complementa al framing "sistema nervioso / corteza": la IA razona el intento sobre la
evidencia que Sentinel ya filtró. **No se afirma** "Sentinel es más inteligente que una IA".

## 5. Estado arquitectónico de los IOCs (B4) — sin misterios

```text
Cloud production path (worker + engine threat_intel.js): COVERED
Core scanner (@sentinel/core-scanner):                   FROZEN / legacy coverage gap
Reason: production-freeze constraint (AGENTS.md)
```

Antes de tocar el core: change-impact assessment (consumidores, contratos de salida,
fixtures/goldens). Fuera de este baseline.

## 6. Roadmap (futuro, NO en este baseline)

- **P1 — Corpus adversarial**: ataques que no parecen ataques (aliasing, wrapper functions,
  variables intermedias, encoded payloads, indirect execution, dependency confusion,
  lifecycle indirectos, CI multi-step, split payload, malicioso-que-parece-benigno y
  benigno-que-parece-malicioso). Requisito: 5 PRs es poco para claims generales.
- **P2 — Calibración capability≠intent**: `new Function()` solo = REVIEW (sin network,
  sin secret access, sin exfil); `new Function()` + input + network + secrets = CRITICAL.
  **No bajar el detector para inflar el benchmark**: es optimizar la métrica, no el producto.
  Evolución del modelo: CAPABILITY → CONTEXT → CORRELATION → INTENT → SEVERITY → VERDICT.
  B2 como plantilla de "abstraer el comportamiento" (direct access, `env["X"]`, Object.keys,
  destructuring, aliasing → SECRET_ACCESS; SECRET_ACCESS + NETWORK → EXFILTRATION).
- **P3 — Benchmark multi-modelo científico**: GPT + Claude + Gemini sobre el mismo corpus,
  mismo diff/contexto/instrucciones/ground truth/timeout; medir precision, recall, F1,
  FP-rate, FN-rate, latency, tokens, cost, variance. Conclusión defendible: "Sentinel iguala
  o supera a modelos frontier en categorías X y ofrece determinismo/auditabilidad".
