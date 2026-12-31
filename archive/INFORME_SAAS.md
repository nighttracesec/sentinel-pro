# Informe Técnico del SaaS: Sentinel Cloud

> Documento completo de arquitectura, flujos, datos, límites y estado del producto.
> Preparado para revisión de producto por ChatGPT.

---

## Índice

1. [Flujo Completo del Usuario](#1-flujo-completo-del-usuario)
2. [Arquitectura Lógica](#2-arquitectura-lógica)
3. [Tecnologías](#3-tecnologías)
4. [Flujo de Datos](#4-flujo-de-datos)
5. [Flujo de un PR Real](#5-flujo-de-un-pr-real)
6. [Límites del Sistema](#6-límites-del-sistema)
7. [Roadmap y Estado](#7-roadmap-y-estado)
8. [Evidencia de Funcionamiento](#8-evidencia-de-funcionamiento)

---

## 1. Flujo Completo del Usuario

### 1.1 Landing → Login → Dashboard

```
USUARIO
  │
  ├─ [1] Llega a sentinel.app (Landing page)
  │     • Hero: "AI-Powered Supply Chain Security"
  │     • Feature cards: AST scanning, secret detection, SBOM, CI/CD integration
  │     • Pricing section: PRO ($39.99), PRO QUANTUM ($79.99), ENTERPRISE ($789.99)
  │     • CTA: "Start Scanning" → /auth/login
  │
  ├─ [2] /auth/login
  │     • Botón "Sign in with GitHub"
  │     • Redirección a GitHub OAuth (via Supabase Auth)
  │     • Scope: email + read:user + repo (para acceso a repos privados)
  │
  ├─ [3] GitHub OAuth Callback (/auth/callback)
  │     • Supabase intercambia code por session
  │     • Trigger handle_new_user() crea profile en Supabase (tier='FREE')
  │     • Backfill: si el trigger falló, se crea profile manualmente
  │     • Redirección a /dashboard
  │
  └─ [4] /dashboard
        • Sidebar con: Repos, Forensics, Admin (si es admin), Settings
        • Hero: "Welcome, {username}"
        • Stats cards: repos tracked, last scan result, plan tier
        • "Connect a Repository" button (si no hay repos)
        • Lista de repositorios tracked con último scan y riesgo
```

**Evidencia:** `src/app/page.tsx` (Landing), `src/app/auth/login/route.ts` (OAuth init), `src/app/auth/callback/route.ts` (callback), `src/app/dashboard/page.tsx`

### 1.2 Conectar Repositorio

```
DASHBOARD
  │
  ├─ [5] Click "Add Repository" → modal de búsqueda
  │     • GET /api/repos → lista repos desde GitHub API (listUserRepos)
  │     • Input de búsqueda con autocomplete
  │
  ├─ [6] Selecciona repo → POST /api/repos { repoFullName }
  │     • csrfGuard (token validation)
  │     • getAuthUser() → identifica usuario
  │     • checkReposLimit() → verifica que no exceda MAX_REPOS del plan
  │     • getDb().prepare("INSERT INTO repositories") → SQLite
  │     • incrementApiCall() → registra uso
  │     • Retorna { success, repo }
  │
  └─ [7] Repo aparece en dashboard con estado "No scans yet"
```

**Evidencia:** `src/app/api/repos/route.ts`, `src/lib/github.ts` (listUserRepos), `src/lib/plan-gate.ts` (checkReposLimit)

### 1.3 Webhook GitHub (PR Detection)

```
GITHUB
  │
  ├─ [8] Usuario configura webhook manualmente en GitHub:
  │     • Payload URL: https://sentinel.app/api/webhook/github
  │     • Events: Pull requests, Push
  │     • Content type: application/json
  │
  ├─ [9] Llega PR → GitHub POSTea al webhook
  │     • Verificación de firma HMAC-SHA256 (GitHub secret)
  │
  ├─ [10] Webhook crea scan_job con status='PENDING'
  │     • INSERT INTO scan_jobs (user_id, repo_full_name, pr_number, status)
  │
  └─ [11] Worker Railway lo recoge vía Supabase Realtime
        • Channel: postgres_changes ON scan_jobs WHERE status=eq.PENDING
        • Atomic lock: UPDATE scan_jobs SET status='PROCESSING' WHERE status='PENDING'
        • Procesa el scan (ver flujo del PR)
```

**NOTA:** El webhook handler NO está implementado. La tabla `scan_jobs` y el worker existen, pero falta el endpoint `/api/webhook/github`. Actualmente los scans se gatillan manualmente desde el dashboard.

### 1.4 Dashboard → Forensics

```
DASHBOARD
  │
  ├─ [12] Click en repo → /repos/{repoId}
  │     • GET /api/repos/{id} → detalles del repo + baseline
  │     • Lista de scan_jobs ordenados por fecha descendente
  │     • Cada job muestra: PR number, risk score, verdict, timestamp
  │     • Botones: "Scan PR", "Full Analysis", "Share Access"
  │
  ├─ [13] Click "Scan PR" → modal: ingresa PR number
  │     • POST /api/scan/pr { repoFullName, prNumber }
  │     • Scan sincrónico (espera resultado)
  │     • Retorna: Executive Report (ver sección 5)
  │
  ├─ [14] Click "Full Analysis" → POST /api/forensics/analyze
  │     • Análisis asincrónico con baseline
  │     • Escanea TODO el repo (no solo el diff del PR)
  │     • Retorna report con risk score, breakdown, differential
  │
  └─ [15] Click en un scan previo → /forensics/{jobId}
        • Report completo con hallazgos
        • Filtros: severity, type, file path
        • Feedback: TP/FP flags
        • Opciones: export, re-scan, delete
```

**Evidencia:** `src/app/api/scan/pr/route.ts`, `src/app/api/forensics/analyze/route.ts`, `src/app/api/forensics/feedback/route.ts`

---

## 2. Arquitectura Lógica

### 2.1 Diagrama de Capas

```
┌─────────────────────────────────────────────────────────────┐
│                     VERGEL (Frontend)                        │
│  Next.js 14 App Router + Tailwind + shadcn/ui + Recharts     │
│  ┌──────────┬──────────┬──────────┬──────────┬────────────┐  │
│  │ Landing  │Dashboard │ Forensics│  Admin   │  Settings  │  │
│  └──────────┴──────────┴──────────┴──────────┴────────────┘  │
├─────────────────────────────────────────────────────────────┤
│              VERGEL (API Routes - Next.js)                    │
│  ┌──────┬──────┬──────┬──────┬──────┬──────┬──────┬──────┐  │
│  │ Auth │ Repos│ Scan │Foren-│Billing│Access│ Admin│ Cron │  │
│  │      │      │ /pr  │ sics │       │      │      │      │  │
│  └──────┴──────┴──────┴──────┴──────┴──────┴──────┴──────┘  │
│              ┌─────────────────────────────┐                 │
│              │   Capa de Servicios (src/lib) │                 │
│              │  plan-gate  usage-meter       │                 │
│              │  github     csrf              │                 │
│              │  admin      audit             │                 │
│              │  waf        ip-block          │                 │
│              │  crypto     notifier          │                 │
│              │  supabase   randomId          │                 │
│              └─────────────────────────────┘                 │
├─────────────────────────────────────────────────────────────┤
│              RAILWAY (Worker - Node.js)                       │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  Supabase Realtime Listener                          │    │
│  │         ↓                                            │    │
│  │  Job Processor (scan-bridge.cjs)                     │    │
│  │         ↓                                            │    │
│  │  Scanner Engine (packages/worker/core/scanner/)      │    │
│  │  ┌──────────┬──────────┬──────────┬──────────────┐  │    │
│  │  │ AST      │Confidence│ Supply   │ Binary/      │  │    │
│  │  │Inspector │ Scorer   │ Chain    │ Entropy/     │  │    │
│  │  │          │          │ Shield   │ Unicode      │  │    │
│  │  └──────────┴──────────┴──────────┴──────────────┘  │    │
│  └─────────────────────────────────────────────────────┘    │
├─────────────────────────────────────────────────────────────┤
│              SUPABASE (Datos)                                 │
│  ┌──────────┬──────────┬──────────┬──────────┬────────────┐  │
│  │ Auth     │ profiles │scan_jobs │audit_logs│intelligence │  │
│  │(GitHub   │          │          │          │ _events    │  │
│  │ OAuth)   │          │          │          │            │  │
│  └──────────┴──────────┴──────────┴──────────┴────────────┘  │
│              ┌────────────────────────────────────┐          │
│              │ SQLite Local (~/.sentinel/web.db)   │          │
│              │ repositories  scan_cache            │          │
│              │ scan_jobs     usage_logs            │          │
│              │ finding_feedback  shared_access     │          │
│              └────────────────────────────────────┘          │
└─────────────────────────────────────────────────────────────┘
```

### 2.2 Quién llama a Quién (Call Graph)

```
HTTP Request
   │
   ▼
Middleware (src/middleware.ts)
   ├── URL length guard
   ├── CORS headers
   ├── Brute-force detection
   ├── IP block check (src/lib/ip-block.ts)
   ├── WAF (src/lib/waf.ts)
   ├── Rate limiting (Upstash Redis / in-memory)
   ├── CSP headers
   ├── Session refresh (supabase.auth.getUser)
   └── Guest route guard
   │
   ▼
API Route Handler (src/app/api/*/route.ts)
   │
   ├── plan-gate.ts
   │    ├── getAuthUser() → Supabase session || PayPal cookie
   │    ├── checkPlanGate(tier) → profile-store.getProfileTier()
   │    └── checkReposLimit() → getDb().repositories count
   │
   ├── usage-meter.ts (src/lib/usage-meter.ts)
   │    ├── incrementScanCount() → usage-store (dual-write)
   │    ├── incrementApiCall() → usage-store (dual-write)
   │    └── getThrottlingStatusForUser() → usage-store
   │
   ├── csrf.ts → csrfGuard(request)
   │
   └── db/stores/
        ├── usage-store.ts → getDb() [SQLite] + supabase.rpc() [Supabase]
        └── profile-store.ts → getDb() [SQLite] + supabase.from() [Supabase]
   │
   ▼
Scan Execution
   ├── Sincrónico: PRScannerService.scanPR() (src/core/engine/)
   │    ├── ast_inspector.analyze() (packages/worker/core/scanner/)
   │    ├── ConfidenceScorer → Trigger Levels 1/2/3
   │    ├── ScoringEngine → calculateFileRisk() → calculateGlobalScore()
   │    ├── RiskOrchestrator → arbitrate() → BLOCK or PASS
   │    └── ExecutiveReportBuilder → 3-tier report
   │
   └── Asincrónico: Railway Worker
        ├── Supabase Realtime detecta scan_job PENDING
        ├── Atomic lock → PROCESSING
        ├── git clone --depth 50
        ├── scan-bridge → core/scanner/index.js
        │    ├── Directory traversal (depth 5)
        │    ├── Per-file scan (capability_graph, regex, semantic, taint-lite)
        │    ├── Binary/entropy/unicode detectors
        │    ├── Supply Chain Shield (typosquatting, lifecycle, lockfile)
        │    └── RiskOrchestrator → verdict
        ├── Insert into intelligence_events
        └── Update scan_jobs → COMPLETED
```

### 2.3 Dónde termina cada request

| Tipo de Request | Tiempo de Vida | Resultado Final |
|---|---|---|
| `GET /api/health` | <50ms | JSON `{ status, supabase, sqlite }` |
| `GET /api/auth/status` | <100ms | JSON `{ authenticated, username, provider }` |
| `POST /api/repos` | <500ms | JSON `{ success, repo }` + SQLite INSERT |
| `POST /api/scan/pr` | 3-30s | JSON Executive Report + scan_cache INSERT |
| `POST /api/forensics/analyze` | 10-120s | JSON Report + signature + scan_jobs INSERT |
| `POST /api/billing/webhook` | <1s | 200 OK + profiles UPDATE + audit_log INSERT |
| `GET /api/dashboard/trends` | <500ms | JSON aggregated trends |
| Worker async scan | 30-300s | intelligence_events INSERT + scan_jobs UPDATE |

### 2.4 Infraestructura Cloud

| Componente | Proveedor | Rol |
|---|---|---|
| Frontend + API | **Vercel** (serverless Edge + Serverless Functions) | Next.js App Router, SSR, API routes |
| Worker | **Railway** (Node.js container, 512MB RAM) | Escaneo asincrónico, Supabase Realtime listener |
| Base de datos primaria | **Supabase** (PostgreSQL) | Auth, profiles, scan_jobs, audit_logs, intelligence_events |
| Base de datos local | **SQLite** (better-sqlite3, ~/.sentinel/web.db) | Repos, scan_cache, shared_access, finding_feedback (migrando) |
| Cache de rate limiting | **Upstash Redis** (o in-memory fallback) | Rate limiting distribuido |
| Autenticación | **Supabase Auth** + PayPal OAuth (legacy) | GitHub OAuth, sesiones SSR |
| Pagos | **PayPal Subscriptions API v1** | Billing recurrente, webhooks |
| Monitoreo | **Sentry** | Error tracking |
| Alertas | **Slack Webhook** | Alertas de billing, admin, errores |
| Threat Intel | **Supabase intelligence_events** | IOCs dinámicos actualizados vía cron |

---

## 3. Tecnologías

### Stack Completo

| Capa | Tecnología | Versión | Propósito |
|---|---|---|---|
| **Frontend** | Next.js 14 (App Router) | ^14.2 | SSR, routing, API routes |
| **Lenguaje** | TypeScript | ^5.x | Tipado en frontend + backend |
| **Estilos** | Tailwind CSS | ^3.x | Utility-first CSS |
| **UI** | shadcn/ui + Radix UI | Latest | Componentes accesibles |
| **Gráficos** | Recharts | ^2.x | Dashboard trends charts |
| **Auth** | @supabase/ssr | ^0.5.x | Server-side Supabase session |
| **Auth Client** | @supabase/supabase-js | ^2.x | Supabase client (browser) |
| **DB SQLite** | better-sqlite3 | ^11.x | Local database |
| **DB Supabase** | PostgreSQL 15 (via Supabase) | 15.x | Cloud database |
| **Worker** | Node.js (Express) | ^20 (Runtime) | Async job processing |
| **Scanner** | CommonJS (via CJS bridge) | - | Detection engine |
| **Crypto** | Node.js crypto (built-in) | - | AES-256-GCM, PBKDF2, HMAC-SHA256 |
| **Pagos** | PayPal REST API v1 | - | Subscriptions, webhooks |
| **Cache** | Upstash Redis | - | Rate limiting |
| **QA** | Vitest | ^4.x | Testing |
| **Lint** | ESLint + Next.js config | ^9.x | Code quality |
| **CI** | GitHub Actions | - | Tests on push |
| **Deploy** | Vercel CLI + Railway CLI | - | Deployment |
| **Error tracking** | Sentry | Latest | Error monitoring |

### Dependencias Clave (package.json)

```json
{
  "dependencies": {
    "next": "^14.2",
    "react": "^18.3",
    "@supabase/ssr": "^0.5.2",
    "@supabase/supabase-js": "^2.49.4",
    "better-sqlite3": "^11.8.1",
    "@upstash/redis": "^1.34.4",
    "@sentry/nextjs": "^9"
  },
  "devDependencies": {
    "typescript": "^5.9",
    "vitest": "^4.1.9",
    "@types/better-sqlite3": "^7.6.13"
  }
}
```

---

## 4. Flujo de Datos

### 4.1 Diagrama General

```
GITHUB
  │
  │  Webhook (NO IMPLEMENTADO)
  │  API REST (listUserRepos, getPRFiles, getRepoTree)
  │  OAuth (Sign in with GitHub)
  │
  ▼
VERCEL (Next.js)
  │
  ├── API Routes (src/app/api/)
  │    │
  │    ├── Auth → Supabase Auth (session cookie)
  │    │         → PayPal OAuth (encrypted cookie)
  │    │
  │    ├── Repos → SQLite (INSERT/SELECT repositories)
  │    │
  │    ├── Scan/PR → SQLite (scan_cache read/write)
  │    │           → SQLite (usage_logs, daily_scan_logs UPDATE)
  │    │           → Supabase (RPC increment_usage_counter)
  │    │           → GitHub API (fetch PR files)
  │    │           → PRScannerService (inline scan)
  │    │
  │    ├── Forensics → SQLite (scan_jobs, finding_feedback)
  │    │            → GitHub API (fetch repo tree, files)
  │    │            → AST Inspector (scan)
  │    │            → Supabase (profiles upsert, repos upsert)
  │    │
  │    ├── Billing → PayPal API (create/cancel subscription)
  │    │          → Supabase (profiles UPDATE)
  │    │          → SQLite (profiles UPDATE)
  │    │
  │    ├── Admin → Supabase (profiles, auth.users)
  │    │        → SQLite (profiles)
  │    │
  │    └── Cron → Supabase (intelligence_events, profiles)
  │             → SQLite (scan_jobs purge)
  │
  └── Middleware → Upstash Redis (rate limit counters)
                 → SQLite (ip_blocks)
                 → Supabase (session refresh)
  │
  ▼
RAILWAY (Worker)
  │
  ├── Supabase Realtime (scan_jobs INSERT)
  ├── Supabase RPC (atomic job lock)
  ├── GitHub REST API (clone repo + fetch PR)
  ├── Scanner Engine (packages/worker/core/scanner/)
  │    ├── File System (clone directory)
  │    ├── AST Inspector (JS/TS, Python, Go, Rust)
  │    ├── Secret Scanner (regex + entropy)
  │    ├── SCA Engine (npm, pip, go, cargo)
  │    ├── Threat Intel (IOC matching)
  │    ├── Binary Detector (WASM, entropy)
  │    ├── Supply Chain Shield (typosquatting, lifecycle)
  │    └── Risk Orchestrator (scoring, verdict)
  └── Supabase INSERT (intelligence_events)
      Supabase UPDATE (scan_jobs → COMPLETED)
```

### 4.2 Flujo de Datos por Tabla

```
repositories (SQLite)
  Escritura: POST /api/repos, Forensics/analyze
  Lectura:   GET /api/repos, POST /api/scan/pr, GET /repos/[id]
  Fase:      sqlite (NO migrado aún)

profiles (SQLite + Supabase = DUAL)
  Escritura: Webhooks PayPal, Change-plan, Cancel, Admin, Account-delete
  Lectura:   Plan-gate (getProfileTier), Billing/subscription
  Fase:      dual

usage_logs (SQLite + Supabase = DUAL)
  Escritura: incrementScanCount, incrementApiCall
  Lectura:   getUsage, checkApiQuota
  Fase:      dual

daily_scan_logs (SQLite + Supabase = DUAL)
  Escritura: incrementScanCount
  Lectura:   getDailyScanCount, getThrottlingStatusForUser
  Fase:      dual

scan_jobs (SQLite)
  Escritura: Forensics/analyze, Forensics/delete, Worker
  Lectura:   Dashboard/trends, Forensics detail
  Fase:      sqlite (NO migrado)

scan_cache (SQLite)
  Escritura: POST /api/scan/pr (caching de resultados)
  Lectura:   POST /api/scan/pr (cache hit check)
  Fase:      sqlite (NO migrado)

finding_feedback (SQLite)
  Escritura: POST /api/forensics/feedback
  Lectura:   Forensics detail page
  Fase:      sqlite (NO migrado)

shared_access + logs (SQLite)
  Escritura: POST /api/access/share, DELETE /api/access/[token]
  Lectura:   GET /api/access/[token]/*
  Fase:      sqlite (NO migrado)

audit_logs (Supabase)
  Escritura: Admin actions, Billing changes, Account actions
  Lectura:   Admin audit view + integrity verification
  Fase:      supabase (YA migrado)

intelligence_events (Supabase)
  Escritura: Worker (resultados de escaneo asincrónico)
  Lectura:   Threat intel sync, Forensics
  Fase:      supabase (solo worker)
```

---

## 5. Flujo de un PR Real

### 5.1 Seguimiento extremo a extremo

```
PR #42 abierto en github.com/user/repo
  │
  │ [Escenario A: Webhook implementado]
  ├── GitHub POST /api/webhook/github (NO IMPLEMENTADO)
  │     ├── Verificar firma HMAC
  │     ├── Buscar user_id por repo_full_name
  │     └── INSERT scan_jobs (PENDING)
  │
  │ [Escenario B: Usuario hace click en "Scan PR"]
  └── POST /api/scan/pr { repoFullName: "user/repo", prNumber: 42 }
        │
        ▼
      src/app/api/scan/pr/route.ts
        │
        ├── [1] csrfGuard(request) ← verifica header o origin
        │
        ├── [2] getAuthUser() ← ¿quién es?
        │     ├── Supabase session cookie (GitHub user) → { username, email }
        │     └── PayPal cookie fallback (legacy) → { username, email }
        │
        ├── [3] checkPlanGate('PRO') ← ¿tiene permiso?
        │     ├── Admin? → YES (bypass)
        │     ├── Guest? → YES (bypass)
        │     ├── profile-store.getProfileTier(userId)
        │     │    ├── Supabase: SELECT tier FROM profiles WHERE id = ?
        │     │    └── Fallback SQLite: SELECT tier FROM profiles WHERE id = ?
        │     ├── normalizeTier(tier) → "PRO_QUANTUM"
        │     └── indexOf('PRO') <= indexOf('PRO_QUANTUM')? → YES (allowed)
        │
        ├── [4] verifyRepoOwnership(repoFullName, userId)
        │     └── SQLite: SELECT id FROM repositories WHERE github_full_name = ?
        │
        ├── [5] incrementApiCall(userId)
        │     └── usage-store.incrementApiCall(userId)
        │          ├── SQLite: UPDATE usage_logs SET api_calls = api_calls + 1
        │          └── Supabase RPC: increment_usage_counter(p_api_delta=1)
        │
        ├── [6] GitHub: fetch PR metadata → head SHA
        │
        ├── [7] Check scan_cache (24h TTL)
        │     └── SQLite: SELECT FROM scan_cache WHERE repo_full_name AND commit_hash
        │     → CACHE HIT? → return cached report (early exit)
        │
        ├── [8] getThrottlingStatusForUser(userId)
        │     └── getDailyScanCount(userId) → n
        │          ├── Supabase: SELECT scan_count FROM daily_scan_logs
        │          └── Fallback SQLite
        │     └── if n > 100 → LOW_PRIORITY (delay 200ms)
        │     └── if n > 200 → DEGRADED_MODE (delay 1000ms)
        │
        ├── [9] PRScannerService.scanPR(repo, 42, provider_token)
        │     │
        │     ▼
        │   src/core/engine/pr_scanner_service.ts (160 líneas)
        │     │
        │     ├── GitHub: GET /repos/{owner}/{repo}/pulls/{pr}/files
        │     │   → [{ filename: "src/index.js", patch: "@@ -1,5 +1,6 @@\n+eval(...)", status: "modified" }]
        │     │
        │     ├── buildEngineCoverage(files)
        │     │   → js/ts → AST, python → PYTHON_AST, go → GO_AST, other → REGEX_ONLY
        │     │
        │     ├── For each file with patch:
        │     │   │
        │     │   ├── Phase 1: Regex Rules
        │     │   │   scanPatchForRules(filePath, patch)
        │     │   │   → UNSAFE_EVAL (9), OS_CAPABILITY_IMPORT (4), OUTBOUND_NETWORK (5),
        │     │   │     DYNAMIC_REQUIRE (7), PROTOTYPE_POLLUTION (8),
        │     │   │     DESTRUCTIVE_COMMAND (8), SHELL_PIVOT (10),
        │     │   │     DOM_XSS (2-8), OS_COMMAND_EXECUTION (2-9),
        │     │   │     ENV_SECRET_ACCESS (2-5), HARDCODED_SECRET (7)
        │     │   │
        │     │   ├── Phase 2: Contextual Detectors
        │     │   │   DOM_XSS check: ¿static string o interpolación dinámica?
        │     │   │   OS_COMMAND check: ¿static "ls" o variable tainted?
        │     │   │   ENV_SECRET check: ¿config access o secret exfiltración?
        │     │   │   HARDCODED_SECRET check: ¿entropy > 5.8? ¿es test file?
        │     │   │
        │     │   └── Phase 3: Behavioral (adaptativo, si confidence > X)
        │     │       ConfidenceScorer.accumulate(signals)
        │     │       → Logistic function: 100 / (1 + exp(-0.15 * (rawScore - 50)))
        │     │       → Si rawScore >= 30 → Level 2 (lazy base64 decode, semantic analysis)
        │     │       → Si rawScore >= 60 → Level 3 (deep execution graph, cross-file taint)
        │     │
        │     ├── ScoringEngine.calculateFileRisk(findings)
        │     │   → Dedup por type:line
        │     │   → Max computeRankScore() normalizado 0-1
        │     │
        │     ├── ScoringEngine.calculateGlobalScore(fileRisks, scanType='PR')
        │     │   → concentrationIndex, top1Risk, top3AvgRisk, noiseDampenedAverage
        │     │   → globalRaw = 0.40*top1 + 0.25*top3Avg + 0.20*concentration + 0.15*noiseDampened
        │     │   → globalScore = 1 - exp(-2.5 * globalRaw) [exponential dampening for PR]
        │     │   → CAP: if no HIGH/CRITICAL and no kill chain → min(globalScore, 0.28)
        │     │
        │     ├── AuthorBaselineAnalyzer.analyze(author, findings, repo)
        │     │   → ¿Este autor usualmente escribe eval()? → Anomaly score
        │     │   → Si es anomalía → 1.15x multiplier
        │     │
        │     ├── KillChainBuilder.analyze(findings, repo)
        │     │   → ¿Hay SUPPLY_CHAIN_EXECUTION + RCE_CHAIN? → 1.5x multiplier
        │     │   → 3 chain types: SUPPLY_CHAIN, RCE, EXFILTRATION
        │     │
        │     ├── RiskOrchestrator.arbitrate(globalScore, findings, authorBaseline, killChain)
        │     │   → impactScore: rounded to 0-100
        │     │   → verdict: BLOCK if >= 90, PASS otherwise
        │     │   → decisionHash: SHA-256 of repoId:verdict:score
        │     │
        │     └── ExecutiveReportBuilder.build(allData)
        │         → 3-tier report:
        │           Level 1: score, verdict, summary
        │           Level 2: risk breakdown by category, top files
        │           Level 3: raw findings, file paths, risk scores
        │
        ├── [10] Store in scan_cache
        │     └── SQLite: INSERT INTO scan_cache (repo_full_name, commit_hash, report_json)
        │
        ├── [11] incrementScanCount(userId)
        │     └── usage-store.incrementScanCount(userId)
        │          ├── SQLite: UPDATE usage_logs SET scans_count = scans_count + 1
        │          ├── SQLite: UPDATE daily_scan_logs SET scan_count = scan_count + 1
        │          ├── Supabase RPC: increment_usage_counter(p_scan_delta=1)
        │          └── Supabase RPC: increment_daily_scan()
        │
        ├── [12] Calculate scan units
        │     └── calculateScanUnits(totalLines, edsMode)
        │
        └── [13] Return Executive Report
              Response JSON:
              {
                "report": {
                  "level1": {
                    "score": 42,
                    "verdict": "PASS",
                    "summary": "2 findings (1 MEDIUM, 1 LOW)"
                  },
                  "level2": {
                    "bysource": { "secret_scanner": 1, "ast": 1 },
                    "top_files": ["src/index.js"],
                    "total_findings": 2
                  },
                  "level3": {
                    "findings": [
                      { "type": "HARDCODED_SECRET", "severity": "HIGH", "file": "src/index.js", "line": 15 },
                      { "type": "OUTBOUND_NETWORK", "severity": "MEDIUM", "file": "src/utils.js", "line": 42 }
                    ]
                  }
                },
                "signature": "hmac-sha256-signature",
                "cache": "MISS",
                "scan_priority": "NORMAL",
                "execution_ms": 1250
              }
```

### 5.2 Tablas que toca un PR Scan

| Tabla | Operación | Propósito |
|---|---|---|
| `repositories` (SQLite) | SELECT | Verificar ownership |
| `profiles` (Supabase + SQLite) | SELECT | Obtener tier para plan gate |
| `usage_logs` (SQLite + Supabase) | UPDATE + RPC | Incrementar scan count mensual |
| `daily_scan_logs` (SQLite + Supabase) | UPDATE + RPC | Incrementar scan count diario |
| `scan_cache` (SQLite) | SELECT + INSERT | Cachear/recuperar resultado |

### 5.3 Algoritmos que ejecuta

| Algoritmo | Archivo | Input | Output |
|---|---|---|---|
| Regex Rule Scanner | `pr_scanner_service.ts` | File patch | Array de RuleFinding |
| Contextual Detector | `pr_scanner_service.ts` | RuleFinding + patch | Risk-adjusted finding |
| Confidence Scorer | `confidence_scorer.js` | Signals array | Accumulated score |
| Scoring Engine | `scoring_engine.js` | Findings | File risk + Global score |
| Author Baseline Analyzer | `author_baseline.ts` | Author + findings | Anomaly score |
| Kill Chain Builder | `kill_chain_builder.ts` | Findings | Chain types detected |
| Risk Orchestrator | `risk_orchestrator.js` | All scores | Verdict |
| Executive Report Builder | `report_builder.ts` | All data | 3-tier report |

---

## 6. Límites del Sistema

### 6.1 Qué hace Sentinel Cloud

```
✅ REGISTRO Y AUTENTICACIÓN
   - GitHub OAuth (primario)
   - PayPal OAuth (legacy, en desuso)
   - Guest access compartido (password-protected)

✅ GESTIÓN DE REPOSITORIOS
   - Trackear repos públicos y privados (vía GitHub API)
   - Límite por plan: 10/25/∞

✅ ESCANEO DE PR
   - Análisis sincrónico vía API (POST /api/scan/pr)
   - Análisis asincrónico vía Worker Railway
   - Cache de resultados (24h TTL)

✅ ANÁLISIS DE SEGURIDAD
   - AST Inspector (JS/TS, Python, Go, Rust parcial)
   - Secret Scanner (50+ patrones + entropía)
   - Supply Chain Shield (typosquatting, lifecycle, lockfile)
   - SCA Engine (npm, pip, go, cargo — CVE matching)
   - Binary/Entropy/Unicode detectors
   - Threat Intelligence (IOCs dinámicos + seed list)
   - Behavioral analysis (Confidence Scorer, Trigger Levels)

✅ REPORTES Y FORENSICS
   - Executive Report 3 niveles
   - Risk scoring con concentración y dampening
   - Baseline analysis y differential
   - Kill chain correlation
   - Author behavioral anomaly detection
   - Engine coverage disclosure
   - Feedback de hallazgos (TP/FP)

✅ BILLING
   - 3 planes: PRO ($39.99), PRO QUANTUM ($79.99), ENTERPRISE ($789.99)
   - PayPal Subscriptions (crear, cancelar, cambiar plan)
   - Downgrades programados (fin de período)
   - Webhooks PayPal (activación, cancelación, pagos)
   - Throttling por uso (NORMAL → LOW_PRIORITY → DEGRADED_MODE)

✅ COMPARTIR ACCESO
   - Guest links con password (PBKDF2)
   - Máximo de colaboradores por plan
   - Tracking de actividad por guest
   - Lockout por 3 intentos fallidos

✅ ADMINISTRACIÓN
   - Panel admin con CRUD de usuarios
   - Cambio de plan forzado por admin
   - Eliminación de cuentas
   - Auditoría con cadena criptográfica HMAC-SHA256
   - Verificación de integridad de audit chain

✅ SEGURIDAD (WAF/ANTI-ABUSE)
   - WAF con 50+ patrones SQLi, 30+ XSS, 20+ path traversal
   - IP blocking con duraciones progresivas (5min → 30min → 24h → permaban)
   - Brute force protection (progressive delay + lockout)
   - Rate limiting por ruta (Upstash Redis + in-memory fallback)
   - CSRF con origin/referer validation + token store
   - Guest route isolation
   - CSP headers restrictivos
```

### 6.2 Qué NO hace Sentinel Cloud (vs. lo que debería)

```
❌ WEBHOOK DE GITHUB NO IMPLEMENTADO
   - Tabla scan_jobs y worker LISTOS
   - Falta endpoint /api/webhook/github
   - Los scans deben iniciarse manualmente desde el dashboard
   - Impacto: NO HAY AUTO-SCAN. Un PR malicioso puede estar horas
     antes de ser escaneado.

❌ GITHUB CHECK RUNS / STATUS CHECKS
   - No escribe status checks en PRs
   - No bloquea merges automáticamente
   - El resultado solo se ve en el dashboard de Sentinel

❌ SIN INTEGRACIÓN CI/CD
   - No hay GitHub Actions composite action
   - No hay Jenkins plugin
   - No hay GitLab CI integration
   - Solo API REST directa

❌ SIN DETECCIÓN DE DRIFT SQLite→Supabase
   - El dual-write no tiene reconciliación automática
   - Si una write falla silenciosamente, nunca se recupera
   - Las métricas existen, pero no hay alerta automática ni repair

❌ SIN COLAS DE REINTENTO
   - Si el worker falla procesando un job, el status queda en PROCESSING
   - No hay retry automático
   - No hay DLQ (dead letter queue)

❌ SIN OBSERVABILIDAD DE USUARIO
   - No hay logs de actividad visibles para el usuario
   - No hay historial de acceso
   - No hay notificaciones (email, in-app)

❌ SIN ONBOARDING
   - El dashboard asume que el usuario sabe qué hacer
   - No hay wizard de configuración inicial
   - No hay tooltips ni guías contextuales

❌ SIN EXPORTACIÓN DE REPORTES
   - No hay PDF ni CSV export
   - No hay compartir reporte por link (solo guest access al repo)
```

### 6.3 Qué hace CLI vs. Cloud vs. Oracle

```
┌─────────────────────────────────────────────────────────────────┐
│                      SENTINEL CLOUD                              │
│  • Dashboard web con reports visuales                            │
│  • Escaneo de PRs (sincrónico + worker asincrónico)              │
│  • Baseline analysis + differential                              │
│  • Guest sharing con password                                    │
│  • Billing y planes                                              │
│  • Panel admin                                                   │
│  • Audit trail criptográfico                                     │
│  • Engine coverage disclosure                                    │
│  • API REST para integración                                     │
│  • SBOM generation (CycloneDX + SPDX)                            │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                      SENTINEL CLI                                 │
│  • LiteScanner (engine degradado intencionalmente)               │
│  • OS Guard (shell interception)                                 │
│  • Integrity Manager (detecta modificaciones no autorizadas)     │
│  • Baseline Management                                           │
│  • MCP/MSP agent integration                                     │
│  • Signal Vault (almacenamiento local de hallazgos)              │
│  • Sin billing, sin dashboard, sin auth                          │
│  • Gratuito, open-source                                         │
│  • Producto separado, NO es "CLI de Cloud"                       │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                      SENTINEL ORACLE                              │
│  • Merge enforcement server (protege branches)                    │
│  • Aísla en servidor independiente (no workstation)               │
│  • Oracle Runtime (Core extendido: contexto histórico,            │
│    persistencia temporal, correlación temporal)                   │
│  • Independiente de Cloud y CLI                                   │
│  • Security boundary: NO comparte red con dev workstation        │
└─────────────────────────────────────────────────────────────────┘
```

### 6.4 Diferencias Clave entre Productos

| Aspecto | Cloud | CLI | Oracle |
|---|---|---|---|
| Target | Equipos de seguridad | Developers individuales | Organizaciones |
| Modelo | SaaS (pago) | Gratuito, open-source | On-premise |
| Engine | Full (AST, Confidence, etc.) | Lite (degradado) | Full + Oracle Runtime |
| Auth | GitHub OAuth + PayPal | Ninguna (local) | M2M tokens |
| UI | Dashboard web | Terminal | Server + webhook |
| Billing | Sí (PayPal) | No | Enterprise contract |
| Deploy | Vercel + Railway | npm install | Docker/self-host |
| Integración | GitHub API | AI agents (MCP/MSP) | Git hooks |

---

## 7. Roadmap y Estado

### 7.1 Estado por Feature

```
PRODUCCIÓN (funcionando en sentinel.app)
═══════════════════════════════════════════
  ✅ Autenticación GitHub OAuth
  ✅ Login PayPal (legacy, funcional)
  ✅ Dashboard con repos y trends
  ✅ Escaneo de PR (sincrónico, vía API)
  ✅ Forensics (análisis completo con baseline)
  ✅ AST Inspector (JS/TS, Python, Go)
  ✅ Secret Scanner (50+ patrones)
  ✅ SCA Engine (npm, pip, go, cargo)
  ✅ Binary/Entropy/Unicode detectors
  ✅ Supply Chain Shield
  ✅ Threat Intelligence (IOCs)
  ✅ Risk Scoring con concentración
  ✅ Kill Chain Builder
  ✅ Executive Reports (3 niveles)
  ✅ Guest access compartido
  ✅ Billing PayPal (3 planes)
  ✅ Admin panel (usuarios, stats, auditoría)
  ✅ WAF / Rate limiting / IP blocking
  ✅ Audit trail criptográfico
  ✅ SBOM generation
  ✅ Migración dual-write (3 tablas en dual)

BETA (funcional, con limitaciones conocidas)
═══════════════════════════════════════════
  🟡 Dual-write SQLite→Supabase (3/11 tablas migradas)
  🟡 Worker Railway (asincrónico, sin webhook que lo gatille)
  🟡 Author Baseline Analyzer (sin datos históricos suficientes)
  🟡 Confidence Scorer + Trigger Levels (sin producción que valide thresholds)
  🟡 Guest access (sin UI de gestión)
  🟡 Throttling (límites no calibrados en producción)

EXPERIMENTAL (implementado pero sin validación)
═══════════════════════════════════════════
  🔬 Oracle Merge Enforcement (no desplegado, sin integración con Cloud)
  🔬 MCP/MSP Agent Integration (CLI, sin docs públicos)
  🔬 Policy Engine (código listo, sin UI de configuración)
  🔬 PR Policy Engine (path policies, sin UI)
  🔬 Report Signing (Enterprise: HMAC-SHA256 con clave privada, sin usar)

NO IMPLEMENTADO
═══════════════════════════════════════════
  ❌ Webhook GitHub (tabla y worker listos, falta endpoint)
  ❌ GitHub Status Checks / Check Runs
  ❌ Notificaciones (email, Slack, in-app)
  ❌ Onboarding wizard
  ❌ Export PDF/CSV de reportes
  ❌ Integración CI/CD (GitHub Actions, Jenkins, GitLab)
  ❌ Drift detection automático SQLite→Supabase
  ❌ Cola de reintentos (DLQ para workers fallidos)
  ❌ Historial de actividad visible al usuario
  ❌ Single sign-on (SAML/SSO)
  ❌ Webhooks salientes (para integración con SIEM)
  ❌ API pública documentada
```

### 7.2 Línea de Tiempo Proyectada

```
FASE ACTUAL (Julio 2026)
  │
  ├── Migración SQLite → Supabase
  │     ├── Fase 1-3: profiles, usage_logs, daily_scan_logs (COMPLETADO)
  │     ├── Fase 4:   repositories (PENDIENTE)
  │     ├── Fase 5:   scan_jobs (PENDIENTE)
  │     ├── Fase 6:   scan_cache (PENDIENTE)
  │     ├── Fase 7:   shared_access (PENDIENTE)
  │     ├── Fase 8:   finding_feedback (PENDIENTE)
  │     └── Fase 10:  Eliminar SQLite (PENDIENTE)
  │
  ├── Fix TypeScript errors (Dashboard.tsx, RepoDetailView.tsx, client.ts)
  ├── Drift detection telemetry
  └── Webhook GitHub (habilitar auto-scan)
  
PRÓXIMO HITO (Agosto 2026)
  │
  ├── Webhook GitHub + auto-scan en producción
  ├── 11/11 tablas en dual
  ├── Drift detection + alertas
  └── Primea validación de 24h sin drift

SIGUIENTES HITOS
  │
  ├── GitHub Status Checks (septiembre)
  ├── Notificaciones email (septiembre)
  ├── Onboarding wizard (octubre)
  ├── API pública documentada (octubre)
  └── Migración completa: retirar SQLite (noviembre)
```

---

## 8. Evidencia de Funcionamiento

### 8.1 Tests (853 pasan, 31 archivos)

```
npx vitest run
→ 31 test files passed
→ 853 tests passed
→ 10.64s duration

Tests relevantes al SaaS:
  • billing/account-delete.test.ts       (7 tests)  ✓ Eliminación de cuenta
  • billing/change-plan.test.ts          (9 tests)  ✓ Upgrade/downgrade detection
  • billing/cron-downgrades.test.ts      (4 tests)  ✓ Downgrades programados
  • billing/plan-gate.test.ts           (21 tests)  ✓ Plan gate + normalizeTier
  • billing/webhook.test.ts             (7 tests)  ✓ Webhook processing
  • db/dual-write.test.ts               (12 tests)  ✓ Dual-write consistency
  • db/concurrency.test.ts              (5 tests)   ✓ Concurrency 1000x
  • frontend/auth-callback.test.ts      (5 tests)   ✓ Auth callback redirect
  • frontend/landing-page.test.ts       (3 tests)   ✓ Landing page URLs
  • integration/auth-flow.test.ts       (1 test)    ✓ Auth flow
  • engine/pr_scanner_service.test.ts   (26 tests)  ✓ PR scanning pipeline
  • engine/ip-block-integration.test.ts (5 tests)   ✓ IP block + Supabase
```

### 8.2 Concurrencia Validada

```
✓ 1000 concurrent incrementScanCount → scan_count = 1000 (587ms)
✓ Two workers 500+500 → total 1000 (364ms)  
✓ 1000 concurrent incrementApiCalls → api_calls = 1000 (204ms)
✓ 100 concurrent getProfileTier reads → consistentes (15ms)
```

SQLite con WAL + synchronous=NORMAL maneja 1000 writes concurrentes sin corrupción. Las RPC de Supabase usan `INSERT ON CONFLICT DO UPDATE` para evitar race conditions.

### 8.3 Arquitectura de Migración (Dual-Write)

```
Fase actual de cada tabla:

  profiles:          DUAL   ✓ (Lee Supabase, escribe a ambas)
  usage_logs:        DUAL   ✓ (Lee Supabase, escribe a ambas)
  daily_scan_logs:   DUAL   ✓ (Lee Supabase, escribe a ambas)
  repositories:      SQLITE ⏳ (No migrado)
  scan_jobs:         SQLITE ⏳ (No migrado)
  scan_cache:        SQLITE ⏳ (No migrado)
  finding_feedback:  SQLITE ⏳ (No migrado)
  shared_access:     SQLITE ⏳ (No migrado)
  shared_access_logs:SQLITE ⏳ (No migrado)
  audit_logs:        SUPABASE ✅ (Ya migrado)

Política de tolerancia a fallos:
  • SQLite OK + Supabase FAIL → log warning, request continúa
  • Supabase OK + SQLite FAIL → log error, request continúa  
  • Ambos FAIL → request continúa (best-effort)

Métricas por tabla:
  sqliteWritesOk / sqliteWritesFail
  supabaseWritesOk / supabaseWritesFail
  sqliteReadsOk / supabaseReadsOk
  lastDriftCheck / driftFound
```

### 8.4 Estructura de Archivos Clave

```
src/
├── app/
│   ├── layout.tsx              ← Root layout
│   ├── page.tsx                ← Landing page
│   ├── middleware.ts            ← Seguridad: WAF, rate-limit, IP-block, auth
│   ├── dashboard/page.tsx      ← Dashboard principal
│   ├── repos/[id]/page.tsx     ← Repo detail + scan history
│   ├── forensics/[id]/page.tsx ← Forensics detail + findings
│   ├── admin/page.tsx          ← Admin panel
│   ├── auth/login/page.tsx     ← Login page
│   ├── auth/callback/route.ts  ← OAuth callback handler
│   └── api/
│       ├── auth/*              ← Auth endpoints (login, logout, status, PayPal)
│       ├── repos/route.ts      ← Repos CRUD
│       ├── scan/pr/route.ts    ← PR scan (punto de entrada principal)
│       ├── forensics/*         ← Forensics endpoints
│       ├── billing/*           ← Billing endpoints
│       ├── admin/*             ← Admin endpoints
│       ├── access/*            ← Guest access endpoints
│       ├── cron/*              ← Cron jobs (threat-intel, downgrades)
│       └── health/route.ts     ← Health check
├── lib/
│   ├── db/
│   │   ├── index.ts            ← Dual-write adapter + phase management
│   │   └── stores/
│   │       ├── usage-store.ts  ← Usage operations (dual-write)
│   │       └── profile-store.ts← Profile operations (dual-write)
│   ├── plan-gate.ts            ← Plan authorization gate
│   ├── usage-meter.ts          ← Usage tracking + throttling
│   ├── local-db.ts             ← SQLite singleton + schema
│   ├── github.ts               ← GitHub REST API client
│   ├── admin.ts                ← Admin detection + Supabase admin client
│   ├── audit.ts                ← Cryptographic audit trail
│   ├── csrf.ts                 ← CSRF protection
│   ├── crypto.ts               ← AES-256-GCM encryption
│   ├── waf.ts                  ← Web Application Firewall
│   ├── ip-block.ts             ← IP blocking with escalation
│   ├── brute-force.ts          ← Brute force protection
│   └── http.ts                 ← HTTP utilities
├── core/engine/
│   ├── pr_scanner_service.ts   ← PR scanner service
│   ├── report_builder.ts       ← Executive report builder
│   ├── kill_chain_builder.ts   ← Kill chain correlation
│   └── author_baseline.ts      ← Author anomaly detection
└── utils/
    ├── planFeatures.ts         ← Plan capabilities matrix
    └── supabase/client.ts      ← Supabase client

packages/worker/
├── index.js                    ← Worker entry point (Supabase Realtime)
├── scan-bridge.cjs             ← CJS bridge to scanner
├── Dockerfile                  ← Railway container
├── nixpacks.toml               ← Railway build config
└── core/scanner/
    ├── index.js                ← Scanner orchestrator
    ├── ast_inspector.js        ← Deep AST analysis (827 lines)
    ├── capability_graph.js     ← Source-sink flow analysis
    ├── semantic_normalizer.js  ← Regex intent extraction
    ├── confidence_scorer.js    ← Behavioral signal accumulation
    ├── trigger_levels.js       ← Multi-level analysis (1/2/3)
    ├── scoring_engine.js       ← Finding + global scoring
    ├── risk_orchestrator.js    ← Final verdict
    ├── threat_intel.js         ← IOC matching
    ├── threat_memory.js        ← Temporal threat memory
    ├── supply_chain_shield.js  ← Typosquatting + dependency confusion
    ├── lifecycle_filter.js     ← Lifecycle script analysis
    ├── lockfile_filter.js      ← Lockfile integrity
    ├── config_integrity.js     ← .npmrc/.yarnrc checks
    ├── policy_engine.js        ← Organizational policies
    ├── pr_policy_engine.js     ← PR path policies
    ├── reputation_layer.js     ← Package reputation
    ├── forensics.js            ← Git blame accountability
    ├── file_classifier.js      ← Binary detection
    ├── cache_engine.js         ← File-level cache
    ├── detectors/
    │   ├── binary.js           ← Binary/WASM analysis
    │   ├── entropy.js          ← High-entropy detection
    │   └── unicode.js          ← Invisible unicode detection
    ├── adapters/
    │   ├── npm_adapter.js      ← npm/yarn/pnpm adapter
    │   ├── pip_adapter.js      ← pip adapter
    │   └── docker_adapter.js   ← Docker adapter
    └── rules/
        ├── secrets.yaml        ← 15+ secret patterns
        ├── malware.yaml        ← 15+ malware patterns
        ├── python.yaml         ← Python-specific
        ├── go.yaml             ← Go-specific
        └── supply-chain.yaml   ← Supply chain patterns

supabase/migrations/
├── 20260703000000_create_on_auth_user_created_trigger.sql
├── 20260703000001_backfill_missing_profiles.sql
├── 20260703000002_fix_repositories_add_columns.sql
├── 20260703000003_fix_finding_feedback_verdict.sql
├── 20260703000004_create_daily_scan_logs.sql
├── 20260703000005_create_shared_access_tables.sql
├── 20260703000006_fix_profiles_tier_constraint.sql
└── 20260703000007_create_rpc_increment_usage.sql

Schema completo: 11 tablas en SQLite + 12 tablas en Supabase

Datos de sesión actual:
  • 31 archivos de test, 853 tests
  • 17 tests NUEVOS de dual-write + concurrencia
  • 3 tablas en fase dual
  • Typecheck: solo errores pre-existentes (Dashboard.tsx, RepoDetailView.tsx)
```

---

*Documento generado el 2026-07-03. Basado en análisis estático del código fuente en `C:\Users\sleyt\sentinel-cloud`.*
