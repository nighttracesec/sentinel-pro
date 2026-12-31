# Schema-Contract Audit — `scan_jobs` (user_id / status)

Audit-only. **No migrations written, no prod changes, no commits.** Determinación del contrato
canónico de `scan_jobs` antes de decidir cualquier alineación. Evidencia empírica (probes read-only
contra `qjzonyoaxjrxklbvumdi.supabase.co` con service role) + código + historial git + migraciones.

---

## 1. Historia del schema

| Evento | Fuente | Contrato introducido |
|---|---|---|
| `scan_jobs` creada | `20260427010000` (commit `ddc46b9` 04-28) | `user_id UUID NOT NULL` (**sin FK**), `status job_status_enum ('PENDING','PROCESSING','COMPLETED','FAILED')`, policies INSERT/SELECT `auth.uid() = user_id` |
| `is_pinned`, `user_note` | `20260430000000` (04-30) | ALTER scan_jobs |
| `scan_type` + soft-delete | `20260430010000` (04-30) | ALTER scan_jobs |
| `repo_hash TEXT` | `20260503010000` (05-03) | "silent insert failures" fix |
| 2ª definición | `20260519000000` (05-20, `9476752`) | `CREATE TABLE IF NOT EXISTS` con `user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE` y `status VARCHAR(50)`; policy service-role ALL; política SELECT |
| `deleted_at` index | `20260527010000` (05-27) | `idx_scan_jobs_deleted_at` |
| CANCELLED en código (1ª vez) | `bca8bca` (05-24) — `git log -S 'CANCELLED'` | contrato de estado en UI/worker; **ninguna migración añadió CANCELLED al enum** |
| GitHub App: `github-app` + `user_id:'github-app'` | `f387da9` (07-04) — webhook `route.ts`, `GITHUB_APP_SCAN_OWNER` | **el sentinel nace en el código**, commiteado |
| `dedup_key`, `pr_commit_sha`, `installation_id`, `scan_priority` | `20260703000008` (07-03/04) | ALTER scan_jobs + `idx_scan_jobs_dedup_key` (UNIQUE parcial) |
| `claim_pending_job` (claim) | `20260703000009` (aplicada) | claim sin lease |
| `recover_stuck_jobs` | `20260703000010` (aplicada) | recuperación |
| `claimed_until TIMESTAMPTZ` + RPCs | `20260703000012` (aplicada) | claim/heartbeat/recover con lease por tiempo |
| RLS diseñada **para** `user_id='github-app'` (string) | `20260704000001` (aplicada) | acceso por `installation_id` + `repo_hash::uuid`; comentario explícito: "GitHub App scans have user_id = 'github-app' (string, not UUID)" |
| RLS ownership vía repositories | `20260803000002` (aplicada) | SELECT: `user_id` OR `installation` OR repo-owned; INSERT policy TO public (luego eliminada) |
| CHECK `repo_full_name`, `pr_number>0`; **DROP policy INSERT** | `20260803000004` (aplicada) | solo service-role/RPC puede insertar |
| Drops índices | `20260802000002` (aplicada) | `idx_scan_jobs_priority`, `idx_scan_jobs_claimed_until` eliminados |
| Lease token en claim (worker_lease) | `20260703000013` (**pendiente**, untracked) | mint per-claim token |
| RPC `cancel_and_create_scan_job` (CANCELLED) | `20260703000014` (**pendiente**, untracked) | cancel+create atómico; INSERT `user_id = p_user_id` |

**Hechos de arqueología:**
- `supabase/migrations/` está gitignored; `supabase migration list` compara **versiones, no contenido**.
- El esquema remoto (enum + FK) **no es reproducible** por la cadena local: `20260427010000` crea enum sin FK; `20260519000000` es `IF NOT EXISTS` (no-op si la tabla existe; y si no existe daría VARCHAR); **ninguna** migración hace `ALTER COLUMN status TYPE job_status_enum` ni `ADD CONSTRAINT ... REFERENCES auth.users` sobre tabla existente. → DDL externo no registrado (SQL editor) o archivos locales divergentes de lo desplegado. **El historial de migraciones no es un registro fiel del schema.**

## 2. Contrato de escritura (productores)

| Productor | Fichero | user_id | status | dedup_key | lease | Estados terminales |
|---|---|---|---|---|---|---|
| Webhook insert/reactivar/cancelar | `webhook/route.ts:73,88,96,105` | `'github-app'` (constante, hardcode; param `userId` siempre null) | PENDING; CANCELLED (cancel) | `repo#sha`; reactiva CANCELLED/FAILED in place | ninguno | CANCELLED |
| Webhook RPC (TX#7) | `webhook/route.ts:223-231` + `00014` | `p_user_id='github-app'` | CANCELLED→PENDING | dedup | — | CANCELLED |
| Forensics analyze (local→supabase best-effort) | `forensics/analyze/route.ts:131,197,401` | `getAuthUserId(req) ?? 'anonymous'` | PROCESSING → scanStatus | `dedupKey` | — | COMPLETED/FAILED |
| Worker complete | `packages/worker/queue/job-queue.js:37-89` | — | `result.status || COMPLETED` | — | `.eq('metadata->>worker_lease', token)` **solo si token** (00013) | COMPLETED/FAILED |
| Worker fail | `job-queue.js:103-114` | — | FAILED | — | **sin guard** | FAILED |
| Worker retry | `job-queue.js:116-144` | — | PENDING | — | guarded por `status='PROCESSING'` | — |
| RPC claim (desplegado 00012) | `00012` | devuelve user_id | PROCESSING | — | `claimed_until=now+2min` (sin token) | — |
| RPC claim (pendiente 00013) | `00013` | idem | PROCESSING | — | mint `metadata.worker_lease` (UUID) | — |
| RPC recover_stuck_jobs | `00012` | — | PROCESSING→PENDING | — | por `claimed_until`/`updated_at` | — |
| Cron retention/purge | `cron/downgrades/route.ts:121,134,170,186` | `.eq('user_id', profile.id)` | — | — | — | — |
| UI "scan now" (browser, anon) | `RepoDetailView.tsx:765` | `user.id` (INSERT) | COMPLETED | — | — | **bloqueado por RLS en prod (sin policy INSERT)** |
| UI pin/note (browser, anon) | `RepoDetailView.tsx:589,642` | `.eq('user_id', user.id)` (UPDATE) | — | — | — | **bloqueado por RLS en prod (sin policy UPDATE)** |

Escritores legítimos en prod: **solo service-role** (webhook, forensics, worker, cron) y RPCs
(claim/heartbeat/recover, granteados a service_role tras el hotfix 08-02).

## 3. Contrato de lectura

| Lector | Fichero | Filtros | user_id | github-app | claimed/lease | Cliente |
|---|---|---|---|---|---|---|
| Historial de scan (diff/correlate/pr) | `lib/repo-scan-scope.ts:44-50` | repo + `.eq('user_id', scope)` con scope ∈ {subjectId, `'github-app'`} + `status=COMPLETED` | **sí, exacto** | **sí, sentinel** | no | service role |
| Diff metadata update | `scan/diff/route.ts:87-90` | `id` | no | no | no | service role |
| Dashboard baseline/activity | `Dashboard.tsx:126-151` | `repo_hash` + `deleted_at` (sin user_id/status) | no | **vía RLS** | no | anon (RLS) |
| Repo detail jobs | `RepoDetailView.tsx:381-445` | `repo_hash` (sin user_id) | no | **vía RLS** | no | anon (RLS) |
| Worker replay | `job-queue.js:189-198` | `status=PENDING` | no | no | no | service role |
| Cron purge | `cron/downgrades/route.ts` | `deleted_at` / `user_id` | retención | **gap: nunca purga app-scans** | no | service role |
| Realtime worker | `job-queue.js:165-187` | INSERT status=PENDING | no | no | no | service role |
| Realtime UI | `RepoDetailView.tsx:222-230,511-519` | `repo_hash` | no | no | no | anon |
| E2E | `__tests__/e2e/supabase_lease_concurrency.test.ts` | repo | — | — | sí | service role |

**RLS desplegada sobre scan_jobs (tras 00004):** solo SELECT. `"Users can see their own scans"`
(`user_id = auth.uid()`) y `"Users can view their own scan jobs"` (`user_id` OR `installation_id IN
(app_installations.billing_user_id=auth.uid())` OR `repo_hash::uuid` en `repositories` owned).
Sin policy INSERT/UPDATE/DELETE → escritura client-side bloqueada (hallazgo secundario). Service
role bypasea RLS en todo.

Conclusión de lectura: la visibilidad de los scans del App **no depende de `user_id`** en el modelo
RLS desplegado — depende del **ownership del repo** (`repositories`). El sentinel solo es necesario
en `repo-scan-scope` (filtro por `user_id='github-app'`).

## 4. Dependencias de schema

- **FK hacia `scan_jobs.user_id`:** ninguna. (FK existente: `scan_jobs_user_id_fkey` → `auth.users(id)`, desde la tabla, no hacia ella.)
- **FK hacia `scan_jobs.id`:** `finding_feedback.scan_job_id` (04-30, ON DELETE CASCADE) y `billing_events.scan_job_id` (05-27). Eliminar scan_jobs con CASCADE limpia ambas.
- **Índices vigentes:** `idx_scan_jobs_status`, `idx_scan_jobs_user` (04-28/05-20), `idx_scan_jobs_created` (05-20), `idx_scan_jobs_dedup_key` (UNIQUE parcial, 00008), `idx_scan_jobs_installation` (00008), `idx_scan_jobs_deleted_at` (05-27). **Eliminados** por 08-02: `idx_scan_jobs_priority`, `idx_scan_jobs_claimed_until`.
- **Policies RLS:** ver §3. Ninguna castea `user_id`. **Verificación importante (corrección):** `auth.uid() = user_id` funciona con `user_id UUID` (uuid=uuid), pero **fallaría si `user_id` fuera TEXT** — ver §5.1. `repo_hash` sí se castea (`::uuid`) — `repo_hash` ya es TEXT.
- **Triggers:** ninguno en scan_jobs (la función `set_updated_at` existe pero sin trigger asociado).
- **Funciones/RPC sobre la tabla:** `claim_pending_job` (desplegada sin token; 00013 pendiente), `heartbeat_job`, `recover_stuck_jobs`, `cancel_and_create_scan_job` (00014 pendiente). Todas `SECURITY DEFINER`, grant a service_role tras hotfix 08-02.

## 5. Comparación de los tres contratos

| Campo | Código | SQLite/local (`local-db.ts:93-112`) | Supabase remoto (probes) |
|---|---|---|---|
| `user_id` | TEXT: UUID real, `'github-app'`, `'anonymous'` | `TEXT NOT NULL`, FK→`profiles(id)` | `UUID NOT NULL`, FK→`auth.users(id)` |
| `status` | PENDING/PROCESSING/COMPLETED/FAILED/**CANCELLED** | `TEXT` (sin enum) | enum `job_status_enum` **sin CANCELLED** |
| `CANCELLED` | **requerido** (webhook cancel, RPC 00014, reactivación) | string libre | **inexistente** (error `invalid input value for enum`) |
| `claimed_until` | lease; limpiado en complete/fail/retry | no existe | `TIMESTAMPTZ` (00012) |
| `metadata` | JSONB + `worker_lease` (00013), `retry_count`, `retry_at` | `TEXT` JSON | `JSONB` |
| `dedup_key` | `repo#sha`, UNIQUE, reactivación in place | `TEXT UNIQUE` | `TEXT` UNIQUE parcial (00008) |
| `repo_hash` | UUID de repositories | `TEXT NOT NULL` | `TEXT` |

**Incompatibilidades local/remoto:** (1) `user_id` tipo y FK; (2) `CANCELLED` ausente del enum →
webhook inoperante en prod por dos vías independientes (insert UUID parse error **y** cancel enum
error); (3) `local-db.ts` `repo_hash TEXT NOT NULL` vs remoto nullable (`repo_hash` sin NOT NULL
— filas legacy null).

### 5.1 Verificación del cast `uuid = text` (corrección)

Reclamación del draft: "auth.uid() = user_id funciona igual con UUID o TEXT". **Incorrecta.**
`auth.uid()` devuelve `uuid`; con `user_id TEXT` la expresión `auth.uid() = user_id` es `uuid = text`
y **falla en resolución de operador** (`ERROR: operator does not exist: uuid = text`, SQLSTATE 42883).

Evidencia:
1. **PostgreSQL 8.3 release notes:** "Non-character data types are no longer automatically cast to
   TEXT... an explicit cast to text is now required for all non-character-string types". La resolución
   de operadores para `=` solo considera casts **implícitos**; `uuid→text` no lo es (la excepción que
   conservó 8.3 es solo el operador `||`).
2. **Reportes reales del 42883** para `uuid = text` y `text = uuid` (Stack Overflow "operator does not
   exist: uuid = text", psycopg2, Elevarq "Why you should use the PostgreSQL UUID type"). No existe el
   operador por defecto; hay que crearlo explícitamente o castear.
3. **Probe empírico bloqueado por entorno** (ver §8): sin Postgres local, sin Docker (exigido por
   `supabase db dump`/`pull`), y `DIRECT_URL` de `.env.local` con password rotada
   (`password authentication failed for user "postgres"`). Pendiente de ejecutar cuando haya
   credencial válida o Docker — puro read-only, sin DDL:
   ```sql
   SELECT gen_random_uuid() = gen_random_uuid()::text;   -- ERROR 42883 esperado
   SELECT 'github-app' = gen_random_uuid()::text;        -- 42883 igual
   ```

**Implicación para las alternativas:** si `user_id` fuera TEXT, **todas** las policies RLS
autenticadas fallarían en runtime (`auth.uid() = user_id` sin cast), rompiendo los SELECT del
cliente (Dashboard, RepoDetailView) — no "funciona distinto", deja de funcionar. Opción B (§7)
**exige reescribir las policies**, p.ej. `auth.uid()::text = user_id`. La dirección inversa
(`user_id::uuid`) falla en runtime para sentinels no-uuid. Solo el lado `::text` es seguro para
`user_id TEXT`. SQLite no aplica: tipado dinámico, no hay resolución de operador.

## 6. Punto crítico: `github-app` (dueño vs productor)

**Evidencia:**
1. `repo-scan-scope.ts:12-17` documenta el **diseño intencional**: un repo público puede tener
   múltiples owners; los scans del App son evidencia del repo, legible por cualquier owner que pase
   el gate `resolveOwnedRepo`/`findOwnedRepoById`. Por eso el scope es `user_id = subjectId OR
   user_id = 'github-app'`.
2. La RLS `20260704000001` fue escrita **explícitamente para** `user_id = 'github-app'` (string) y
   da acceso por `installation_id` y por ownership del repo — **no por user_id**. El modelo de
   acceso ya separa: actor ≠ acceso.
3. El webhook **conoce al owner real** (resuelve `billing_user_id` en installation, línea 156-165)
   pero elige escribir `'github-app'` (el param `userId` es dead code, siempre null).
4. Consecuencias observables del sentinel-en-user_id: retención por `user_id=profile.id` **nunca
   purga** app-scans (crecimiento ilimitado); pin/note filtran `user_id=user.id` → no gestionables;
   FK a `auth.users` **imposible** por tipo; en producción no hay fila `'github-app'` (webhook roto).

**Respuesta a las tres hipótesis (A/B/C del checklist):**
- **(A) identidad persistida en user_id — NO.** `'github-app'` no tiene fila en `auth.users` ni debe
  tenerla; es un marcador de origen ("producido por el App"), no un sujeto.
- **(B) actor técnico con otro campo — SÍ.** El modelo correcto separa *actor/productor* de *dueño*.
  Dueño = owner del repo (vía `repositories`, ya desplegado en RLS). Productor = usuario real
  (`user_id UUID nullable`) o el App (campo `source`/`actor_type`).
- **(C) ownership separado — YA ESTÁ PARCIALMENTE HECHO.** La RLS 07-04/08-03 y el gate de
  aplicación (`resolveOwnedRepo`, commit `e48c28a`) ya separan ownership; lo que **no** está
  separado es el actor (sentinel colisionando en `user_id`).

**Conclusión:** `user_id` mezcla dos conceptos. La colisión es real y tiene side effects concretos
(§6.4), no es solo un tema de tipo. El sentinel fue un atajo correcto en intención (compartir
evidencia por repo) pero incorrecto en ubicación (columna de identidad con FK). **No debe decidirse
la migración solo porque "los tests esperan TEXT".**

## 7. Resultado final

### Contrato canónico propuesto
- `scan_jobs.user_id` = **productor**: `UUID NULL` cuando el actor es un usuario real; `NULL` + `source`
  cuando es el App/sistema. El **owner** del scan NO vive aquí — vive en `repositories` (ya es el
  modelo RLS). 
- `scan_jobs.source` (nuevo) = `'user' | 'github_app' | 'system'`; `'anonymous'` → `user_id NULL,
  source 'system'` (o `'anonymous'` explícito).
- `status` enum += `CANCELLED`.
- Lecturas de historial: `repo` + (`source='github_app'` **o** `user_id=subjectId`). Retención:
  por `user_id` **o** `source`. Pin/note: gate por `user_id` **o** `source='github_app'` con owner
  verificado.

### Alternativas y blast radius

**Opción B — alinear remoto a TEXT (mínimo, pero exige reescribir las policies RLS)**
```sql
ALTER TYPE job_status_enum ADD VALUE IF NOT EXISTS 'CANCELLED';
ALTER TABLE scan_jobs DROP CONSTRAINT scan_jobs_user_id_fkey;
ALTER TABLE scan_jobs ALTER COLUMN user_id TYPE TEXT;
ALTER TABLE scan_jobs ALTER COLUMN user_id SET NOT NULL;
```
- Blast radius: reescritura de tabla (pequeña); **cero** cambios de código de aplicación; pero las
  policies RLS **no** sobreviven sin cast (`auth.uid() = user_id` → `uuid = text` → 42883, §5.1) —
  hay que reescribirlas (p.ej. `auth.uid()::text = user_id`) o el cliente autenticado deja de leer.
  Índices se reconstruyen solos; `finding_feedback`/`billing_events` sin impacto (FK apunta a `id`).
  Riesgos: se pierde integridad referencial a `auth.users`; se perpetúa la mezcla actor/dueño y sus
  side effects (§6.4); la retención y pin/note siguen rotos para app-scans.

**Opción C — separar actor/source (arquitectónica, cambios de código)**
- `user_id UUID NULL` + `source TEXT` + ADD VALUE CANCELLED. Cambios: webhook (user_id null +
  source github_app), RPC 00014, `repo-scan-scope` (filtro por source), forensics, local-db,
  tests, UI pin/note/retention. Riesgo: superficie amplia, feature dormida (webhook nunca escribió
  en prod), migración compleja (NULL-ability, backfill de source desde user_id).

**Opción A — UUID fijo para github-app en auth.users**
- Requiere fila sintética en auth.users; modela un no-usuario como usuario; contradice el principio
  de identidad; `'anonymous'` quedaría sin resolver. **Descartada.**

### Recomendación
El audit no decide por el dueño; entrega evidencia. Secuencia sensata:

1. **Cualquier alineación exige baseline real primero** — `pg_dump` vía `DIRECT_URL` (o Docker para
   `db pull`). El historial no es fiel (§1).
2. Si el objetivo es **desplegar las migraciones existentes y desbloquear el webhook dormido**:
   Opción B como alineación mínima (enum CANCELLED + TEXT) + reescritura de policies RLS (§5.1) +
   push 00013/00014. Coincide con el contrato shipped y con `local-db.ts`. Asume la deuda del
   sentinel.
3. Si el objetivo es **producir el webhook a futuro y pagar la deuda**: Opción C como end-state
   canónico, con B como paso intermedio si se quiere paridad inmediata.
4. **Hallazgos secundarios a corregir con la migración:** (a) pin/note/insert client-side muertos
   por RLS (sin policies INSERT/UPDATE) — decidir si se restauran o se confirman service-role-only;
   (b) retención de app-scans; (c) `repo_hash NOT NULL` local vs nullable remoto.
5. Gate de salida: `RUN_SUPABASE_E2E=1` en verde (hoy 3/6: G3-B validado; 3 parity-failures = RPC
   ausente, enum sin CANCELLED, user_id UUID).

### Riesgos por alternativa
- **B:** aceptar la mezcla actor/dueño como permanente; sin FK, no hay garantía de integridad a
  nivel DB (mitigado por gate de aplicación + RLS repo-owned, ya desplegados); obliga a reescribir
  las policies RLS para el cast `auth.uid()::text` (§5.1).
- **C:** esfuerzo/migración grande para una feature que hoy no produce filas; riesgo de romper
  lecturas existentes (necesita backfill de source y ajuste de repo-scan-scope).
- **No hacer nada:** webhook sigue inoperante (insert y cancel fallan); el E2E queda como único
  registro del gap; la deuda no crece ni se paga.

### Decisión del dueño (08-11-2026)
- **Congelar el estado exactamente aquí**: sin `db push`, sin `UUID→TEXT` como contrato definitivo,
  sin usuario sintético en `auth.users`, sin migración improvisada. El E2E 3/6 no se "arregla" con
  DDL a medida.
- **End-state = Opción C** (productor ≠ dueño). TEXT no es deuda permanente; B no es el contrato.
- `user_id` como dimensión de acceso ya está resuelta por `installation_id`/ownership del repo (RLS
  07-04/08-03); `user_id` debe quedar como **productor** (`UUID NULL` + `source`/`actor_type`).
  Naming por congelar — primero la semántica, no el nombre.
- Fase por fase: **baseline real → contract freeze → migration design** → migración que implementa
  el modelo arquitectónico (no una que solo haga pasar los errores E2E) → 00013 lease → 00014 TX#7
  → E2E 6/6 → staging/prod. G3-B/lease y TX#7 **separados** del rediseño de identidad.
- Retención: owner/repository + source/scan-class, no `user_id=profile.id` (gap: app-scans nunca
  se purgan).
- **Corrección aceptada del audit:** la afirmación "uuid=text funciona en policies" no estaba
  probada y era falsa — ver §5.1.
- **Fase A (baseline auténtico) — solo rutas legítimas:** (1) password válida de `DIRECT_URL`
  (reset vía dashboard de Supabase, decisión del dueño) y correr el probe de §5.1 + dump; o (2)
  Docker Desktop + `supabase db dump --linked --schema public`. Sin credenciales improvisadas, sin
  escribir en el remoto. No hay tercera vía en esta máquina (sin psql/Postgres local). Sin baseline
  no se diseña la migración C ni el backfill.

## 8. Archivos tocados por el audit
Ninguno. Documento + probes read-only (§2 del doc previo) + inspección de código.

**Entorno de verificación (limitaciones):** sin Postgres local ni Docker (prerequisito de
`supabase db dump`/`pull`); `DIRECT_URL`/`DATABASE_URL` de `.env.local` con password rotada
(`password authentication failed for user "postgres"`, host
`aws-1-us-east-1.pooler.supabase.com:5432`) — el CLI `supabase` conecta (keychain) pero no ejecuta
SQL arbitrario. Probe pendiente: `C:\Users\sleyt\AppData\Local\Temp\opencode\uuid_text_probe.js`
(requiere `NODE_PATH=C:\Users\sleyt\sentinel-cloud\node_modules` para `pg`). **Baseline real
(Fase A) pendiente:** necesita Docker (o password válida de DIRECT) para `supabase db dump --linked
--schema public`.
