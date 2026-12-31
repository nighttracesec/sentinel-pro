# PROJECT MAP — Sentinel Cloud

Mapa vivo de navegacion. Objetivo: localizar codigo, tests y docs sin re-buscar.
Lee esto primero cuando llegues; si algo cambio, actualiza este archivo.

## 1. Comandos operativos

| Task | Comando |
|---|---|
| dev server | `npm run dev` (Next.js, puerto 3000) |
| typecheck | `npm run typecheck` (`tsc --noEmit`) |
| lint | `npm run lint` (eslint; `packages/worker/*.js` ignorado por config) |
| tests | `npm test` (vitest, full) — o `npx vitest run <path>` por area |
| worker | `packages/worker/` es un deploy separado (Render: `sentinel-worker`). CI `deploy-worker.yml` dispara por API. Topología real de los 3 productos en `~/.sentinel/ecosystem/ECOSYSTEM.md` (LOCAL, fuera del repo) |
| migraciones Supabase | `supabase/migrations/`; local-db SQLite se migra en `src/lib/local-db.ts` |

Notas de entorno: `.env.local` tiene `DATABASE_URL`/`DIRECT_URL` viejos y rotos;
para consultas de BD usa la API REST service-role o el CLI supabase. Los tests
de vitest usan `better-sqlite3` en memoria o mocks — no requieren red.

## 2. Arbol fuente (`src/`)

```
src/
  app/            Next.js App Router: paginas (page.tsx) + API routes (api/**/route.ts)
  components/     UI React (Dashboard, RepoDetailView, paneles, modals)
  core/           Motor de analisis (JS/TS)
    engine/       Detection Engine + Context Intelligence (wrappers Cloud)
    engine/sentinel_x/  Sentinel-X: identity/provenance/evidence hypotheses (driver.js)
    enhanced/detectors/ Deteccion "enhanced" (ej. EDR-rules)
    lite/         LiteScanner (CLI, degradado por diseno — no mover)
  lib/            Infraestructura y servicios
    db/stores/    Stores SQLite (repositories, scan-cache, scan-jobs, usage...)
    auth/         API tokens, capabilities, intelligence-auth
    sandbox/      Sandbox del engine de ejecucion (network_monitor, etc.)
  cli/            CLI Sentinel (producto separado: local, OS Guard, integrity)
  types/          Tipos compartidos
  utils/          planFeatures, supabase client, etc.
  __tests__/      Suite vitest (ver seccion 5)
```

## 3. API routes (`src/app/api/`) — mapeo por dominio

| Ruta(s) | Dominio |
|---|---|
| `scan/pr`, `scan/diff`, `scan/correlate`, `scan/remote` | Escaneo de PR. `pr` es el activo; `diff`/`correlate`/`remote` sin consumidor (remote = superficie CLI) |
| `repos`, `dashboard/*` | Repos del usuario + dashboard |
| `forensics/*` (`analyze`, `delete`, `feedback`) | Desglose forense / re-analisis / feedback |
| `access/` (`[token]`, `[token]/*`, `share`) | Shared-access (tokens de invitado, collaborators, jobs, activity) |
| `github-app/*` (`webhook`, `verify`, `status`, `installations`) | Integracion GitHub App; webhook enqueuea scan_jobs |
| `scan-jobs` | Jobs de escaneo (lista/claim) |
| `admin/*` (`users`, `stats`, `api-tokens`, `audit`, `content-intel-*`) | Panel admin (gate: `ADMIN_EMAIL` env) |
| `auth/*` (`login`, `logout`, `status`, `paypal/*`, `capabilities`) | Sesiones Supabase/OAuth + capabilities para API tokens |
| `billing/*` (`subscription`, `webhook`, `change-plan`, `cancel-subscription`) | Planes/pagos PayPal |
| `intelligence/*` (`query`, `match`, `contribute`) | Content-Intel / correlacion (M2M, Bearer token) |
| `investigation/query` | Investigacion/adapter |
| `cron/*` (`threat-intel`, `subscription-reconciliation`, `downgrades`) | Jobs cron |
| `calibration`, `security-contract`, `versions`, `health`, `settings/*`, `account/delete` | Varios: calibracion, contrato de seguridad, versions engine/webhook |

## 4. Pipeline de escaneo (flujo de datos)

```
GitHub PR reabierto / panel  →  POST /api/scan/pr (src/app/api/scan/pr/route.ts)
      │  resolveOwnedRepo + plan-gate + cache check (scan-cache-store)
      v
 PRScannerService.scanPR (src/core/engine/pr_scanner_service.ts)
   → ExecutiveReportBuilder (src/core/engine/report_builder.ts)            ← produce level1/2/3 + breakdown
   → detectors: ast_inspector / detectors (enhanced) / ai-patterns / risk_orchestrator / confidence_scorer
      v
 reponse al front → RepoDetailView (src/components/RepoDetailView.tsx) renderiza:
   BreakdownRadar, SecurityDiffPanel, CorrelatedFindingsPanel, EnhancedDetectionPanel, SBOMView...

Webhook path (GitHub App): /api/github-app/webhook → scan_jobs (Supabase, RPC claim_pending_job)
   → packages/worker (index.js, scan-bridge, core/scanner/*) → check-run en GitHub + metadata
```

Reglas clave de pipeline:
- Cache: `src/lib/db/stores/scan-cache-store.ts` — keyed por `owner_id + repo_full_name + commit_hash`
  (parche de tenencia, ver `supabase/migrations/20260919000001_scan_cache_owner_scope.sql`).
- Fail-closed: severidad CRITICAL floor al score (ver invariantes, seccion 7).
- Telemetria/metadata del scan: `executeAction` en `RepoDetailView.tsx` escribe `verdict`, `filesScanned`,
  `breakdown` canonico `{secrets, injections, vulnerable_deps, files_analyzed}`, timing real.

## 5. Tests (vitest, `src/__tests__/`)

| Dir | Cubre |
|---|---|
| `engine/` | Núcleo: scan PR, report builder, risk/scoring, evidence, sentinel_x, degraded routes, arbitrage/parity, security-diff, webhook cancel-create, stranded jobs |
| `security/` | Tenant isolation, fail-closed, CSRF, WAF, brute-force, plan gates |
| `auth/` | API tokens, capabilities env, ownership, scan_diff cross-user |
| `db/` | Stores SQLite (repositories, scan-cache, scan-jobs), local-db migrations |
| `forensics/` | Forensics analyze/feedback |
| `webhook/` | GitHub App webhook, idempotencia, RPCs |
| `billing/` | Planes, cron-lock, repo-ownership |
| `integration/` | Cross-area (access-share, scan pipeline) |
| `frontend/`, `components/` | Render/UI logic |
| `investigation/` | Adapter investigacion |
| `e2e/` | E2E (pocos) |
| `b5/` | **WIP NO commiteado** (work in progress de benchmarks; puede fallar; excluido de CI) |

Para verificar un cambio rapido: `npx vitest run src/__tests__/<area>`.

## 6. Infra / despliegue

| Pieza | Ubicacion |
|---|---|
| Web app | `src/` (Next, Vercel) — `.github/workflows` CI: gitleaks + eslint + tsc + vitest + build |
| Worker | `packages/worker/` (Node, Render `sentinel-worker`; apunta también a Supabase scan_jobs). Consume scan_jobs, escribe check-runs y metadata. Railway: vestigio |
| BD cloud | Supabase Postgres — `supabase/migrations/` (RLS por usuario; `service_role` para workers) |
| BD local | SQLite via `better-sqlite3` en `src/lib/local-db.ts` (fallback edge runtime) |
| CLI/Oracle | `src/cli/`, `src/core/lite/` — productos separados (no son ediciones del Cloud) |

## 7. Invariantes de seguridad (no "optimizar")

Fuente: `AGENTS.md`. Los tests de regresion los protegen:
- **Fail-closed severo (TC-02)**: un hallazgo CRITICAL (o HIGH ri≥9, o CRITICAL con intento
  EXFIL/EXEC/MALICIOUS/LOCKDOWN) hace floor del score a BLOCK. `risk_orchestrator` debe estar
  byte-identico entre worker y web. Guard: `fail_closed_verdict_regression.test.ts`.
- **Cache facts, no trust decisions**: los caches compartidos reutilizan análisis de artefactos
  inmutables, NUNCA decisiones de tenant. Clave debe incluir versiones de parser/analysis/capability.
- **Dummy CRM / research tracker**: `%USERPROFILE%\.sentinel\research-tracker.json` y
  `docs/benchmarks/`, `scratch/`, `supabase/.temp/` NO se commitean (gitignored). Ademas, no subir
  `FLIP1-PARITY-REPORT.json`, `docs/audits/`, `.c7-sandbox/`, `.p11-sandbox/`, `src/__tests__/b5/`,
  `src/__tests__/engine/sentinel_x_d2_lockfile_integrity.test.ts`,
  `src/core/engine/sentinel_x/dependencyIdentity.js` (WIP hasta que se decida commitear).

## 8. Docs utililes

| Doc | Contenido |
|---|---|
| `AGENTS.md` | Arquitectura 4-capas, reglas de dependencia, invariantes de seguridad (LEER) |
| `~/.sentinel/ecosystem/` | (LOCAL, fuera del repo) **Ecosistema defensivo**: contexto de cada producto (Cloud/CLI/Oracle), topología real y fronteras. Referencia: `docs/ecosystem` ya no existe en el repo |
| `docs/adr/` | Decisiones arquitecturales (ej. ADR-0012 B5 precision) |
| `docs/security/` | Audits / security postmortems |
| `docs/design/` | Diseños de features |
| `docs/benchmarks/` | Benchmarks del motor (resultados JSON gitignored, no subir) |
| `README.md` / raiz `*.md` | Reports historicos (INFORME_*, PRODUCT_READINESS, SCALABILITY, MIGRATION_PLAN) |

## 9. Atajos rapidez (tareas comunes)

- "El front no renderiza X de un scan": `RepoDetailView.tsx` `executeAction` + `report_builder.ts` + `scan/pr/route.ts`.
- "Quiero tocar el cache de scans": `src/lib/db/stores/scan-cache-store.ts` + `src/lib/local-db.ts` (+ migracion Supabase).
- "Auth/plan": `src/lib/plan-gate.ts`, `src/lib/admin.ts`, `src/app/api/auth/*`, `src/utils/planFeatures.ts`.
- "Problema de webhook/worker": `src/app/api/github-app/webhook/route.ts` → RPCs Supabase → `packages/worker/`.
- "Engine de deteccion": `src/core/engine/*.js` (worker tiene copias en `packages/worker/core/scanner/`).