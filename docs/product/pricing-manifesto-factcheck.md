# Pricing Manifesto — Fact-Check (2026-08-16)

Verificación de las 8 afirmaciones del manifiesto de pricing de Sentinel (3 repos:
`sentinel-cloud`, `sentinel-cli`, `sentinel-oracle`) contra el código real. Este documento
no es marketing: es la auditoría interna previa a hacer afirmaciones públicas.

## Veredicto

| # | Afirmación del manifiesto | Estado | Evidencia |
|---|---|---|---|
| 1 | Oracle "corteza de enforcement" | **CIERTO** | Merge-control server con enforcement real: `sentinel-oracle` (`merge` gates, blocked/unblocked, webhook, PR analysis) |
| 2 | Oracle ejecuta "sin embargo LLM cero" | **CIERTO con matiz** | Detección sin LLM y determinista; pero `src/ai/*` (Ollama local) existe para análisis opcional con LLM local. "0-LLM" debe declararse por defecto, no como absoluto |
| 3 | "3 productos, 3 motores" | **CIERTO** | Cloud = worker scanner; CLI = LiteScanner (degradado por diseño); Oracle = scanner + intel/merge |
| 4 | "Análisis de señal estática avanzado" | **CIERTO** | Capability graph, kill chain, confidence scoring, semantic normalizer, threat intel (miles de C2/IOC) |
| 5 | "1 click = deploy Railway HA" | **FALSO / PENDIENTE** | Worker Cloud NO está desplegado: `railway deployment list` muestra 0 deployments activos (todos REMOVED). Intentado `railway up --detach` (auth local válida, CLI 4.43.0) → **"Your trial has expired. Please select a plan to continue using Railway."** El bloqueo es billing, no secreto. Acción del owner: elegir plan en Railway; luego deploy local (`railway up`) o por CI (`RAILWAY_TOKEN` en GitHub secrets) |
| 6 | "Railway HA Oracle" | **INCORRECTO** | Oracle se ejecuta self-hosted (sin dependencia de Railway). La arquitectura no soporta "Railway HA Oracle" — es un claim inconsistente |
| 7 | Matemática del 20% | **INCORRECTO** | $789.99×12 = $9,479.88; 20% = **$7,583.90** (no $7,500, que es ~21%). Recomendado: corregir a $7,583.90 o decir "~21%" |
| 8 | "3-month Design Partner" vs "Locked 1 año" | **RESUELTO** | El manifiesto mezclaba dos términos. Decisión tomada (2026-08-16): **Design Partner a $500/mo, precio locked 12 meses, ventana de enrolamiento de 3 meses post-GA**. "3-month" = ventana para entrar; "locked 1 año" = duración del precio |

## Matemática correcta (para reusar)

- Anual: $789.99 × 12 = **$9,479.88**
- 20%: $7,583.90 (redondear a "~$7,600" o "~21%" si se usa $7,500)
- Comparado con $1,500/mo de referencia: $789.99 ≈ **47% más barato**
- Plan actual en la web: `isPreRelease=false`, Subscribe activo — el gate de público está en la
  decisión, no en el código

## Acciones recomendadas

1. Corregir la matemática anual del manifiesto.
2. Eliminar "Railway HA Oracle" del roadmap (contradice la arquitectura self-hosted).
3. Añadir scope explícito de determinismo: "0-LLM por defecto" (Cloud/CLI ciertos; Oracle con
   Ollama opcional).
4. ~~Unificar el plazo del programa Design Partner~~ **Hecho**: $500/mo, locked 12 meses, ventana de
   enrolamiento 3 meses post-GA.
5. Gate de pricing: decidir si se publica el plan (con evidencia de benchmarks) antes de ir a
   público. La evidencia técnica vive en `docs/benchmarks/`.

## Bloqueo de deploy (única acción solo-del-owner)

El worker `sentinel-engine` no tiene deployment activo y **el trial de Railway expiró**. Elegir un
plan en Railway (billing) desbloquea el deploy; después se puede:
- deploy inmediato vía CLI local: `railway up --detach` en `packages/worker`, o
- CI: `gh secret set RAILWAY_TOKEN -R javier20dev25/sentinel-cloud` + `workflow_dispatch` de
  `deploy-worker.yml`.

## Recomendación de posicionamiento

- Mantener **$789.99/mo** (premium, con Dashboard + RBAC + SSO + reportes).
- Design Partners a **$500/mo** (early-adopter, locked pricing, feedback a cambio de precio
  bajo, el equivalente del "funding pricing" de Supabase/Linear).
- Frame: *"Oracle enforcement real en producción, análisis determinista sin LLM por defecto"* —
  con los resultados de `docs/benchmarks/` como evidencia.
