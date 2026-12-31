# Sentinel Cloud — Internal Control / Roadmap

> **Control interno.** No exponer en producción. Solo para el agente y el desarrollador principal.

---

## Estrategia de Producto (Decidido)

- **1 solo plan**: Enterprise ($789.99/mes). Sin PRO, sin PRO QUANTUM.
- **CLI** = motor local gratuito, intencionalmente degradado (LiteScanner).
- **Oracle** = versión on-premise auto-gestionada, merge authority, aislamiento físico.
- **Cloud** = SaaS con toda la inteligencia del motor Enterprise. No es "Oracle en la nube".
- Los 3 productos comparten el mismo Sentinel Core (detection engine + context intelligence).
- Las diferencias entre productos son intencionales, no arquitectónicas.

---

## Features Futuras (Priorizadas)

### P0 — Portar Scan Modal de Oracle a Cloud

Oracle muestra en su modal de scan:
- Risk Score Ring (radial)
- Risk Breakdown Bars (CRIT/HIGH/MED/LOW)
- Attack Surface Impact (6 category cards)
- Findings table con ID, CWE, Confidence %
- Timeline (PR Created → Scanned → Authorized)
- Per-file diff stats (filename, +/- , KB, changes)
- Radar Chart (10 security modules)
- Intel sections (Dependencies, Endpoints, Secrets, Capabilities)
- AI Analysis inline
- Export SARIF + Print/PDF

Cloud actualmente solo muestra findings table + deep dive.
**Acción**: Migrar el template de `showScanReport()` de Oracle (`public/app.js:1569-1751`) a Cloud como componente React.

### P1 — Explain Risk (Port desde Oracle)

Oracle desglosa el risk score en componentes:
```
41% AST
18% secrets
12% confianza baja
21% nuevos endpoints
8% permisos
```
Cloud debe mostrar lo mismo. Copiar lógica desde Oracle.

### P1 — Risk Delta

Mostrar Δ entre scan actual y anterior del mismo repo:
```
Último PR: 41
Actual: 72
Δ +31
```
Con desglose de qué cambió (+18 endpoints, +7 exec(), +4 secrets, +2 permisos).

### P2 — Confidence Heatmap

Mapa visual archivo-por-archivo del nivel de confianza:
```
backend/   ███
frontend/  █████████
tests/     █
```

### P2 — Similar PR Search (sin almacenar código completo)

Buscar en historial de scans PRs similares por fingerprint:
- Almacenar: fingerprint del diff, risk score, autor, timestamp, verdict
- NO almacenar: código completo del PR (GitHub ya lo tiene)
- Mostrar: "Este PR se parece 94% a PR #184 (benigno)" o "89% a PR #12 (blacklist)"

### P2 — Repository Memory

Cloud recuerda findings históricos por repo/autor.
- "Hace 8 meses apareció este mismo patrón en otro PR de este autor"
- Basado en fingerprint + hash de hallazgos

### P3 — Trust Evolution (Timeline)

Gráfico temporal del risk score a través de PRs consecutivos.
- Detectar tendencias: "El riesgo está aumentando", "Este developer lleva 4 PRs incrementando privilegios"

### P3 — Security Timeline

Línea temporal de cambios de seguridad en el repo:
```
Hace 4 meses → se añadió OAuth
Hace 2 semanas → JWT
Hace 1 semana → Redis
Ahora → eval()
```

### P4 — Security Fingerprint

Generar un "ADN" del repositorio basado en tech stack + capabilities.
Detectar PRs que rompen el perfil histórico.
Requiere ML/heuristics engine. Investigar factibilidad.

### P4 — Rare Behavior Detection

Detectar cuando un PR introduce capabilities nunca antes vistas en el repo.
Ejemplo: "Primera vez que aparece child_process en este repositorio".
Riesgo: Falsas alarmas frecuentes en PRs legítimos que tocan cosas nuevas.

### P4 — Prediction

"Si este PR se mergea, el riesgo esperado del repositorio subirá de 21 a 37".
Más relevante para CLI/Oracle. Cloud puede mostrar tendencia.

### Never (Decidido No Hacer)

- ❌ Chat integrado
- ❌ Tickets / issue tracking
- ❌ Soporte premium como feature
- ❌ Múltiples roles de usuario
- ❌ Calendarios
- ❌ Cosas de gestión (ya lo hace medio mundo)

---

## Observaciones Técnicas

### Trust Evolution
Oracle ya tiene historial de scans por PR (`oracle.db` tiene el histórico).
Cloud necesita su propia tabla de historial de risk scores por repo+PR.

### Risk Delta
Oracle ya calcula `riskScore` por PR. Cloud solo necesita:
1. Almacenar último risk score por repo
2. Calcular Δ al recibir nuevo scan
3. Mostrar en UI

### Explain Risk
Oracle ya tiene el desglose en `IntelReport`. Migrar a Cloud:
- El `ExecutiveReportBuilder` ya tiene `level1` con score.
- Falta: desglose por categoría (AST, secrets, confianza, endpoints, permisos).
- Copiar lógica desde Oracle `server.ts:534-668` a Cloud `report_builder.ts`.

### Similar PR Search
- No almacenar código completo del PR en BD.
- Almacenar solo: fingerprint (hash del diff), risk score, autor, timestamp, resultado (block/pass).
- GitHub ya tiene el diff completo.
- Búsqueda por similitud de fingerprint (embeddings o hashes inteligentes).

### Confidence Heatmap
- Oracle lo renderiza en canvas (radar chart).
- Portar a Cloud como componente React (usar Chart.js o canvas nativo).

### Repository Memory
- Cloud ya tiene `scan_jobs` table con findings históricos.
- Falta: lógica de correlación entre scans para detectar patrones repetidos.

---

## Notas de Arquitectura

```
Sentinel Cloud (Next.js App Router)
├── src/core/engine/          → Lógica de análisis (report builder, scanner)
├── src/components/           → UI React
├── src/lib/                  → Utilidades compartidas
├── src/app/api/              → API routes
└── .opencode/                → Control interno (NO ir a producción)
```

**Regla**: Los algoritmos de detección y razonamiento van en Sentinel Core (repositorio compartido).
La UI, workflows, y lógica de producto van en cada producto específico.
No mover código solo porque está duplicado. Mover solo cuando la propiedad arquitectónica esté clara.

---

## Historial de Decisiones

| Fecha | Decisión |
|-------|----------|
| 2026-07-06 | Colapsar de 3 planes (PRO/PRO_QUANTUM/ENTERPRISE) a 1 plan (ENTERPRISE) |
| 2026-07-06 | Oracle NO será versión online de sí mismo. Cloud es SaaS, Oracle es on-premise. |
| 2026-07-06 | CLI se mantiene como herramienta local gratuita con LiteScanner degradado. |
