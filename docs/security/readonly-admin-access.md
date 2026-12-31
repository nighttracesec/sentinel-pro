# Read-only admin access for /cloud

**Estado**: diseño e implementación listos (migración + mint + skill). **Aplicación a
producción pendiente del owner** (Railway/ Supabase SQL editor), ver "Aplicar en producción".

## Problema

El skill `/cloud` (métricas de producción: usuarios, repos, PRs escaneados, hallazgos por
severidad, patrones repetidos) autenticaba con `SUPABASE_SERVICE_ROLE_KEY`. Esa key tiene
poder de escritura total (todas las tablas, BYPASSRLS, puede crear/borrar). Para un flujo de
solo auditoría es over-privileged: un prompt adversario sobre el agente podría mutar datos.

## Solución (principio de menor privilegio)

| Pieza | Qué hace | Archivo |
|---|---|---|
| Rol `sentinel_readonly` | Postgres `NOLOGIN BYPASSRLS`, **SELECT-only** en schema `public` (tablas + secuencias + default privileges futuros). Sin USAGE en `auth`. Sin DML/DDL. | `supabase/migrations/20260805000000_create_readonly_admin_role.sql` |
| Mint de JWT | HS256 firmado con `SUPABASE_JWT_SECRET`, `role=sentinel_readonly`, expira en 24h. Output = `SUPABASE_READONLY_KEY`. | `scripts/admin/mint_readonly_token.ts` |
| Skill actualizado | Usa `SUPABASE_READONLY_KEY`; si no existe, aborta (no degrada a service_role). Queries SELECT puro. | `~/.agents/skills/cloud/SKILL.md` |

Por qué `BYPASSRLS`: las tablas de métricas (profiles, scan_jobs, usage_logs) tienen RLS
orientado al owner de cada fila; un rol de auditoría necesita ver todas las filas. BYPASSRLS
sin privilegios de escritura = solo lectura total. Alternativa conservadora si no se quiere
BYPASSRLS: añadir políticas `SELECT` por tabla — mayor superficie de mantenimiento.

## Seguridad

- **Solo SELECT**: `GRANT SELECT` es la única concesión; `NOLOGIN` impide conexiones directas
  del rol (solo vía SET ROLE de PostgREST). Sin grants en `auth.*` ni en funciones.
- **Rotación**: re-acuñar el JWT diario (exp 24h) no requiere tocar el rol; si se rota
  `SUPABASE_JWT_SECRET`, todos los tokens viejos mueren y hay que re-acuñar.
- **Auditabilidad**: cada ejecución del skill es una sesión de lectura; nada se escribe.

## Aplicar en producción (owner)

1. Aplicar la migración (SQL editor de Supabase o `supabase db push`):
   `supabase/migrations/20260805000000_create_readonly_admin_role.sql`
2. Acuñar el token desde el entorno con el secreto:
   `$env:SUPABASE_URL=...; $env:SUPABASE_JWT_SECRET=...; npx tsx scripts/admin/mint_readonly_token.ts`
3. Publicar la variable para uso local (recomendado para skills `/cloud` y `/admsentinel`):
   añade `SUPABASE_READONLY_KEY=<token>` a `.env.local` (o al entorno del host desde
   donde se ejecuten los skills). Si se necesita en hosting, publicar en el entorno del
   servicio correspondiente en Render (dashboard → servicio → Environment).
4. Verificar: `curl -H "apikey: <token>" -H "Authorization: Bearer <token>" "<url>/rest/v1/profiles?select=id&limit=1"` → 200.
   Y un intento de escritura debe fallar: `.../rest/v1/profiles` con POST → 401/405.
5. Limitar/revocar `SUPABASE_SERVICE_ROLE_KEY` del entorno del worker una vez confirmado
   que el rol readonly cubre las auditorías (el worker **sí** necesita service_role para
   operar; la rotación aplica solo a usos de auditoría).

## Verificación automatizada (cuando el rol exista en un entorno)

```sql
-- Debe devolver solo SELECT en public
SELECT * FROM information_schema.role_table_grants WHERE grantee = 'sentinel_readonly';
-- Debe devolver 0 filas (sin escritura)
SELECT * FROM information_schema.role_table_grants
WHERE grantee = 'sentinel_readonly' AND privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER');
```

## Tareas futuras relacionadas

- `core-scanner change-impact assessment` (independiente, no bloqueado por esto).
- Gateway `/api/investigation/query` funcional en producción (hoy la autoridad de tokens vive en
  SQLite efímera de Vercel; ver SKILL.md "Limite conocido (V0)"). El rol read-only de este doc
  cubre el flujo directo PostgREST del skill mientras el gateway no esté operativo.
