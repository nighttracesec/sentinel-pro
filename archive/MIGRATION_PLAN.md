# Plan de Migración: SQLite → Supabase

> **Objetivo:** Eliminar la dependencia de SQLite en las rutas de producción de Vercel, migrando toda la persistencia a Supabase PostgreSQL.

---

## 0. Diagnóstico de esquemas: SQLite vs Supabase

### Tablas que existen en ambos lados

| Tabla | SQLite | Supabase | ¿Compatible? |
|---|---|---|---|
| `profiles` | `tier CHECK(PRO,PRO_QUANTUM,ENTERPRISE)` | `tier DEFAULT 'FREE' CHECK(PRO,PRO_QUANTUM,PRO QUANTUM,ENTERPRISE)` | **⚠️ SQLite no permite FREE explícito.** CHECK diferentes, pero compatibles en la práctica |
| `repositories` | `visibility`, `baseline_risk`, `baseline_breakdown` | Mismas columnas + `visibility` desde migration | **⚠️ FALTA `visibility` en Supabase** |
| `scan_jobs` | `id TEXT`, `user_id TEXT`, sin FK | `id UUID`, `user_id UUID FK auth.users`, `scan_type`, `deleted_at`, `is_pinned`, `user_note`, `repo_hash` | **✅ Supabase tiene más columnas** |
| `finding_feedback` | `verdict CHECK(TP,FP,TN,FN,UNKNOWN,IGNORED)`, `owner_id` | `verdict CHECK(LIKE,DISLIKE)`, `owner_id UUID FK profiles` | **🔴 SCHEMA MISMATCH** — los CHECK de `verdict` son diferentes |
| `audit_logs` | `id INTEGER AUTOINCREMENT`, `integrity_hash`, `previous_hash` | `id UUID`, `integrity_hash NOT NULL`, `previous_hash DEFAULT 'GENESIS_BLOCK'` | **⚠️ La librería `audit.ts` ya escribe a Supabase.** SQLite es secundario |
| `usage_logs` | `id TEXT`, `user_id TEXT` | `id UUID`, `user_id UUID FK auth.users` | **✅ Columnas equivalentes** — pero NADIE escribe a Supabase |
| `scan_cache` | `id TEXT`, `report_json TEXT` | `id UUID`, `report_json JSONB` | **✅ Columnas equivalentes** — pero NADIE escribe a Supabase |
| `ip_blocks` | `ip TEXT PK`, `violations`, `blocked_until INTEGER`, `last_violation INTEGER` | `id BIGINT PK`, `ip TEXT UNIQUE`, `blocked_until TIMESTAMPTZ`, `last_violation TIMESTAMPTZ` | **⚠️ Diferente PK, diferentes tipos** — la migración ya documenta "Managed primarily via SQLite" |
| `webhook_events` | Solo existe, nadie escribe | `id TEXT PK`, `processed_at` | **✅ Supabase ya es primario para idempotencia** |

### Tablas que SOLO existen en SQLite (necesitan nuevas migraciones)

| Tabla | Creada en | Columnas |
|---|---|---|
| `daily_scan_logs` | `local-db.ts:164` | `id TEXT PK`, `user_id TEXT`, `scan_date TEXT`, `scan_count`, `created_at`, `updated_at`, UNIQUE(user_id, scan_date) |
| `shared_access` | `local-db.ts:190` | `id TEXT PK`, `repo_id TEXT FK`, `owner_id TEXT FK`, `password_hash`, `password_salt`, `expires_at`, `is_active`, `created_at` |
| `shared_access_logs` | `local-db.ts:203` | `id TEXT PK`, `access_id TEXT FK`, `guest_user_id`, `guest_name`, `guest_avatar`, `ip_address`, `last_active_at`, `last_login_at`, `failed_attempts`, `locked_until`, `is_online`, `created_at`, `last_action`, `last_action_at`, `total_views` |

---

## 1. Dependencias entre tablas

```
audit_logs
    ↑
profiles  ←  finding_feedback
    ↑
scan_jobs ←  finding_feedback, daily_scan_logs
    ↑
repositories ← shared_access
    ↑
shared_access_logs

independientes:
  usage_logs, scan_cache, ip_blocks
```

**Orden de migración:**
1. `profiles` + `daily_scan_logs` (sin dependencias de otras tablas)
2. `repositories` (depende de profiles para owner_id)
3. `scan_jobs` (depende de profiles para user_id)
4. `finding_feedback` (depende de scan_jobs)
5. `shared_access` + `shared_access_logs` (depende de repositories y profiles)
6. `usage_logs`, `scan_cache` (sin dependencias — tablas ya existen en Supabase)

---

## 2. Plan por fase

### Fase 0: Fix urgente — Crear perfil en GitHub OAuth

**Archivos a modificar:**
- `src/app/auth/callback/route.ts`

**Cambio:** Después de `exchangeCodeForSession()`, agregar:
```typescript
const admin = getSupabaseAdmin();
await admin.from('profiles').insert({
  id: user.id,
  tier: 'FREE',
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
}).select().maybeSingle();
```

**O alternativa (mejor):** Crear trigger en Supabase:
```sql
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER AS $$
BEGIN
  INSERT INTO public.profiles (id, email, tier, created_at, updated_at)
  VALUES (NEW.id, NEW.email, 'FREE', NOW(), NOW());
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION public.handle_new_user();
```

**Verificación:** Registrar un usuario nuevo con GitHub → debe aparecer fila en Supabase `profiles` con `tier = 'FREE'`.

---

### Fase 1: Nueva migración Supabase — tablas faltantes

**Archivo nuevo:** `supabase/migrations/20260701000000_complete_migration.sql`

```sql
-- daily_scan_logs
CREATE TABLE IF NOT EXISTS daily_scan_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  scan_date DATE NOT NULL,
  scan_count INTEGER DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, scan_date)
);
ALTER TABLE daily_scan_logs ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Users can view own daily scans" ON daily_scan_logs FOR SELECT USING (auth.uid() = user_id);
CREATE POLICY "Service role can manage daily scans" ON daily_scan_logs FOR ALL USING (auth.role() = 'service_role');

-- shared_access
CREATE TABLE IF NOT EXISTS shared_access (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  repo_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  owner_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  expires_at TIMESTAMPTZ,
  is_active BOOLEAN DEFAULT TRUE,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
ALTER TABLE shared_access ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Owners can manage shared access" ON shared_access FOR ALL USING (auth.uid() = owner_id);
CREATE INDEX idx_shared_access_owner ON shared_access(owner_id);

-- shared_access_logs
CREATE TABLE IF NOT EXISTS shared_access_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  access_id UUID NOT NULL REFERENCES shared_access(id) ON DELETE CASCADE,
  guest_user_id TEXT NOT NULL,
  guest_name TEXT,
  guest_avatar TEXT,
  ip_address TEXT,
  last_active_at TIMESTAMPTZ,
  last_login_at TIMESTAMPTZ DEFAULT NOW(),
  failed_attempts INTEGER DEFAULT 0,
  locked_until TIMESTAMPTZ,
  is_online BOOLEAN DEFAULT FALSE,
  total_views INTEGER DEFAULT 0,
  last_action TEXT DEFAULT '',
  last_action_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT NOW()
);
ALTER TABLE shared_access_logs ENABLE ROW LEVEL SECURITY;
CREATE INDEX idx_shared_access_logs_guest ON shared_access_logs(guest_user_id);
CREATE INDEX idx_shared_access_logs_access ON shared_access_logs(access_id);

-- Add visibility column to repositories (if missing)
ALTER TABLE repositories ADD COLUMN IF NOT EXISTS visibility TEXT DEFAULT 'PUBLIC';

-- Fix finding_feedback verdict CHECK to match SQLite values
ALTER TABLE finding_feedback DROP CONSTRAINT IF EXISTS finding_feedback_verdict_check;
ALTER TABLE finding_feedback ADD CONSTRAINT finding_feedback_verdict_check
  CHECK (verdict IN ('TP', 'FP', 'TN', 'FN', 'UNKNOWN', 'IGNORED', 'LIKE', 'DISLIKE'));
```

---

### Fase 2: Adaptador de doble escritura (dual-write)

En lugar de cambiar todas las rutas de golpe, crear un wrapper que escriba a Supabase Y SQLite, con la opción de desactivar SQLite por ruta.

**Archivo nuevo:** `src/lib/supabase-db.ts`

```typescript
import { getSupabaseAdmin } from '@/lib/admin';
import { getDb } from '@/local-db';

// Fases de migración: controlar qué tablas usan SQLite todavía
const MIGRATION_PHASE: Record<string, 'sqlite' | 'dual' | 'supabase'> = {
  // Fase 1: perfiles y daily scans — migrar primero
  profiles: 'dual',
  daily_scan_logs: 'dual',
  // Fase 2: repositorios
  repositories: 'dual',
  // Fase 3: scan_jobs
  scan_jobs: 'dual',
  // Resto se queda en SQLite hasta la siguiente iteración
};

export function needsSqlite(table: string): boolean {
  return MIGRATION_PHASE[table] !== 'supabase';
}

export function needsSupabase(table: string): boolean {
  return MIGRATION_PHASE[table] !== 'sqlite';
}
```

Luego, en cada ruta, cambiar de:
```typescript
const db = getDb();
db.prepare('INSERT INTO repositories ...').run(...);
```
a:
```typescript
const db = getDb();
db.prepare('INSERT INTO repositories ...').run(...);
if (needsSupabase('repositories')) {
  await supabase.from('repositories').insert({ ... });
}
```

Y para lecturas, cambiar de:
```typescript
const db = getDb();
const row = db.prepare('SELECT ...').get(...);
```
a:
```typescript
const { data } = await supabase.from('repositories').select('*').eq(...).single();
if (needsSqlite('repositories') && !data) {
  const db = getDb();
  return db.prepare('SELECT ...').get(...);
}
```

**Objetivo:** Poder hacer rollout gradual por tabla, sin downtime.

---

### Fase 3: Migrar `usage-meter.ts`

**Tablas:** `usage_logs`, `daily_scan_logs`

**Archivos a modificar:**
- `src/lib/usage-meter.ts`

**Estrategia:** Reemplazar `getDb()` por `supabase.from('usage_logs')` y `supabase.from('daily_scan_logs')`.

**Cambios clave:**
- `ensureUsageRecord()` → `supabase.from('usage_logs').upsert()`
- `getUsage()` → `supabase.from('usage_logs').select()`
- `incrementScanCount()` → `supabase.rpc('increment_scan_count', { user_id, month })` o `supabase.from('usage_logs').update()` con read + write
- `incrementApiCall()` → igual
- `getDailyScanCount()` → `supabase.from('daily_scan_logs').select()`

**Problema:** `incrementScanCount` e `incrementApiCall` son writes frecuentes. En SQLite son transacciones síncronas. En Supabase requieren llamadas HTTP. Crear helper:

```sql
-- Nueva función RPC en Supabase
CREATE OR REPLACE FUNCTION increment_usage_counter(
  p_user_id UUID,
  p_month TEXT,
  p_scan_delta INTEGER DEFAULT 0,
  p_api_delta INTEGER DEFAULT 0
) RETURNS void AS $$
BEGIN
  INSERT INTO usage_logs (id, user_id, month, scans_count, api_calls, updated_at)
  VALUES (gen_random_uuid(), p_user_id, p_month, GREATEST(p_scan_delta, 0), GREATEST(p_api_delta, 0), NOW())
  ON CONFLICT (user_id, month) DO UPDATE SET
    scans_count = usage_logs.scans_count + GREATEST(p_scan_delta, 0),
    api_calls = usage_logs.api_calls + GREATEST(p_api_delta, 0),
    updated_at = NOW();
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;
```

Esto evita race conditions y es atómico.

---

### Fase 4: Migrar `repositories`

**Archivos a modificar:**
- `src/app/api/repos/route.ts`

**Cambios en GET:**
- Reemplazar `getLocalUserPlan()` por `getUserPlanFromSupabase()`
- Leer repos desde Supabase en vez de SQLite

**Cambios en POST:**
- Escribir a Supabase `repositories` en vez de SQLite
- Verificar límite vía Supabase

---

### Fase 5: Migrar `scan_jobs`

**Archivos a modificar:**
- `src/app/api/forensics/analyze/route.ts`
- `src/app/api/scan-jobs/route.ts`
- `src/app/api/dashboard/trends/route.ts`
- `src/app/api/forensics/delete/route.ts`

**Cambios:**
- Reemplazar `db.prepare('INSERT INTO scan_jobs ...')` por `supabase.from('scan_jobs').insert()`
- Reemplazar `db.prepare('UPDATE scan_jobs ...')` por `supabase.from('scan_jobs').update()`
- Reemplazar lecturas de `scan_jobs` por queries a Supabase
- Nota: el worker de Railway YA lee `scan_jobs` desde Supabase, así que al migrar las escrituras, el worker empezará a recibir los jobs automáticamente

---

### Fase 6: Migrar `scan_cache`

**Archivos a modificar:**
- `src/app/api/scan/pr/route.ts`

**Cambios:**
- Reemplazar `db.prepare('SELECT ... FROM scan_cache ...')` por `supabase.from('scan_cache').select()`
- Reemplazar `db.prepare('INSERT OR REPLACE INTO scan_cache ...')` por `supabase.from('scan_cache').upsert()`

---

### Fase 7: Migrar `shared_access` y `shared_access_logs`

**Archivos a modificar:**
- `src/app/api/access/share/route.ts`
- `src/app/api/access/[token]/route.ts`
- `src/app/api/access/[token]/verify/route.ts`
- `src/app/api/access/[token]/activity/route.ts`
- `src/app/api/access/[token]/jobs/route.ts`
- `src/app/api/access/[token]/collaborators/route.ts`
- `src/lib/access-share.ts`
- `src/lib/audit-log.ts`

**Nota:** Estas rutas también llaman `getLocalUserPlan()`. Reemplazar por `getUserPlanFromSupabase()`.

---

### Fase 8: Migrar `plan-gate.ts`

**Archivos a modificar:**
- `src/lib/plan-gate.ts`

**Cambios clave:**
1. `checkPlanGate()` línea 81: cambiar de:
   ```typescript
   const rawUserPlan = overridePlan || (username ? getLocalUserPlan(username) : null);
   ```
   a:
   ```typescript
   const rawUserPlan = overridePlan || (username ? await getEffectivePlan(username) : null);
   ```
   **Nota:** Esto requiere que `checkPlanGate()` sea `async`.

2. `checkReposLimit()`: leer repos desde Supabase en vez de SQLite:
   ```typescript
   const supabase = getSupabaseAdmin();
   const { count } = await supabase.from('repositories')
     .select('*', { count: 'exact', head: true })
     .eq('owner_id', username);
   ```

3. `getLocalUserPlan()`: mantener como fallback durante migración, pero marcar como deprecado.

---

### Fase 9: Migrar endpoints de billing y cron

**Ya escriben a Supabase como primario.** Solo falta:
- Eliminar las escrituras duplicadas a SQLite en:
  - `src/app/api/billing/webhook/route.ts` (líneas 194-204, 252-261)
  - `src/app/api/cron/downgrades/route.ts` (líneas 53-59, 156-160)
- Estas líneas actualmente hacen `db.prepare(...)` DESPUÉS de escribir a Supabase. Son seguras de eliminar.

---

### Fase 10: Eliminar SQLite

**Archivos a eliminar o deprecar:**
- `src/lib/local-db.ts` — eliminar o reducir a solo `randomId()`
- `src/lib/ip-block.ts` — migrar a Supabase REST API (que ya existe)
- `next.config.ts` — eliminar `serverExternalPackages: ['better-sqlite3']`

**Dependencias a eliminar:**
- `better-sqlite3` de `package.json`

---

## 3. Resumen de archivos a modificar

| Fase | Archivos | Tablas |
|---|---|---|
| 0 | `auth/callback/route.ts` o migration SQL | `profiles` (creación) |
| 1 | Migration `.sql` nueva | `daily_scan_logs`, `shared_access`, `shared_access_logs`, `repositories.visibility`, `finding_feedback.verdict` |
| 2 | `src/lib/supabase-db.ts` (nuevo) | Control de fases |
| 3 | `src/lib/usage-meter.ts` | `usage_logs`, `daily_scan_logs` |
| 4 | `repos/route.ts` | `repositories` |
| 5 | `forensics/analyze/route.ts`, `scan-jobs/route.ts`, `dashboard/trends/route.ts`, `forensics/delete/route.ts` | `scan_jobs` |
| 6 | `scan/pr/route.ts` | `scan_cache` |
| 7 | `access/*`, `lib/access-share.ts`, `lib/audit-log.ts` | `shared_access`, `shared_access_logs` |
| 8 | `lib/plan-gate.ts` | `profiles`, `repositories` (reads) |
| 9 | `billing/webhook/route.ts`, `cron/downgrades/route.ts` | Eliminar SQLite dual-write |
| 10 | `lib/local-db.ts`, `lib/ip-block.ts`, `next.config.ts`, `package.json` | Limpieza |

---

## 4. Estrategia de rollout

```
Semana 1: Fase 0 (urgente) + Fase 1 (migrations)
Semana 2: Fase 2-3 (usage-meter + wrapper)
Semana 3: Fase 4-6 (repos, scan_jobs, scan_cache)
Semana 4: Fase 7-9 (shared_access, plan-gate, billing cleanup)
Semana 5: Fase 10 (eliminar SQLite)
```

Cada fase debe:
1. Deployarse individualmente
2. Monitorearse en producción 24h
3. Tener rollback plan (revertir el commit)

---

## 5. Verificación por fase

| Fase | Verificación |
|---|---|
| 0 | Registrar nuevo GitHub user → `SELECT * FROM profiles WHERE tier = 'FREE'` |
| 3 | Hacer scan → `SELECT * FROM usage_logs` en Supabase debe tener datos |
| 4 | Agregar repo via `/api/repos` → debe aparecer en Supabase `repositories` |
| 5 | Hacer scan → `SELECT * FROM scan_jobs` en Supabase debe tener el job |
| 6 | Hacer scan → `SELECT * FROM scan_cache` en Supabase debe tener el cache |
| 7 | Compartir acceso → `SELECT * FROM shared_access` en Supabase debe tener datos |
| 8 | `checkPlanGate()` debe leer plan desde Supabase, no SQLite |
| 9 | Webhook PayPal → solo escribe a Supabase, no a SQLite |
| 10 | `getDb()` ya no se llama → eliminar archivo |

**Test de integridad post-migración:**
```sql
-- Verificar que no hay datos huérfanos en SQLite después de migrar
-- (correr desde Railway o self-hosted donde SQLite sea accesible)
SELECT 'usage_logs', COUNT(*) FROM usage_logs
UNION ALL
SELECT 'scan_cache', COUNT(*) FROM scan_cache
UNION ALL
SELECT 'daily_scan_logs', COUNT(*) FROM daily_scan_logs
UNION ALL
SELECT 'shared_access', COUNT(*) FROM shared_access;
```

---

## 6. Rollback plan

Cada fase tiene `MIGRATION_PHASE` en `src/lib/supabase-db.ts`. Si algo falla:

```typescript
const MIGRATION_PHASE: Record<string, 'sqlite' | 'dual' | 'supabase'> = {
  profiles: 'dual',      // <-- cambiar a 'sqlite' para revertir
  daily_scan_logs: 'sqlite',  // <-- rollback
  repositories: 'dual',
  // ...
};
```

Y hacer deploy. Las rutas vuelven a SQLite inmediatamente. Los datos en Supabase quedan pero no se usan.

Si el error es crítico (login roto), revertir el commit:
```bash
git revert HEAD --no-commit
git push
```
