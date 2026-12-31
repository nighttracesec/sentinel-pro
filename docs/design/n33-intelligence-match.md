# N3.3 — Intelligence Match & Evidence Presentation: Protocol Contract (v1)

**Estado:** borrador para ratificación (los puntos marcados `[DECISIÓN]` requieren aprobación explícita; no se implementan umbrales ni semántica sin ratificar).

**Alcance:** define el contrato del lookup de inteligencia **por identity + contentId** que consumen CLI y Oracle durante el scan, las reglas de match (`NO_MATCH / OBSERVED / CORROBORATED / MALICIOUS`), qué evidencia compartida se devuelve, cuándo un match reduce análisis, cuándo contribuye evidencia nueva, y cómo se respeta el TTL de datos del usuario.

**Invariante:** este contrato NO modifica el evidence model (N3.1/N3.2), no agrega campos al pool, no cambia la política de agregación. Todo se calcula **read-only** sobre el pool (`content_intel_evidence`), los records canónicos (`content_intel`) y la telemetría existentes.

---

## 0. Fundamentación (lo que ya existe — no se reinventa)

| Pieza | Dónde vive | Uso en N3.3 |
|---|---|---|
| Lookup por contentId | `POST /api/intelligence/query` (`src/app/api/intelligence/query/route.ts`), `queryContentIntel` (`content_intel_query.ts:82`) | Base para el nivel contentId del match (found/usable/verdict/signature) |
| Contribución | `POST /api/intelligence/contribute`, `applyContribution` (`content_intel_contribution.ts:299`) | Puerta de contribución de evidencia nueva (sin cambios) |
| Pool + corroboración | `decideCanonicalUpgrade` (`content_intel_evidence.ts:206`), `MIN_CORROBORATION=2` (:69), `getObservationsByPackage` (:581) | Nivel identity del match: señales conocidas + corroboración |
| Signals / identity | `signals.ts:20` (taxonomía cerrada 12), `derivePackageIdentity` (:79), `canonicalSignals` (:90) | Validación server-side de `signals`/`identity` del request |
| Veredicto canónico | `lookupContentIntel` (HMAC-verificado), `needsRevalidation` (TTL 7d lógico), `isDecisiveState` | `usable` / fast-path |
| Retención de datos de usuario | `retention.ts:23-30` (14 días: scanResults/humanFeedback/prOutcomes) | Límite: N3.3 no persiste datos de usuario |
| Hashing de identidad | `contributorHash` (sha256 subjectId), `packageIdentityHash` (sha256 de `ecosystem/package@version`) | Nada de identidades crudas cruza la API |
| Auth/plan | `resolveIntelligenceCaller` + `assertLookupCapability` (gate `content_intel_lookup`) | Gate del match |

Hechos verificados en los clientes:
- **CLI** (`sentinel-cli`): ya tiene `fetchLookup`, `fetchContribute`, `findingsToSignals` (mapeo N3.2), `extractIdentity`, `computeContentId` (sha512 del manifest). `scan` **no** hace lookup/contribute automáticamente hoy; son comandos standalone.
- **Oracle** (`sentinel-oracle`): ya hace `lookupCloud` por contentId (fail-closed en 401/403) y `contributeScanEvidence` fire-and-forget (solo deps añadidas con SRI verificado). `enrichContentIntel` solo sube el veredicto local, nunca lo baja. El lookup actual **no** es por identity ni devuelve señales/corroboración.

**Gap que cierra N3.3:** un lookup enriquecido por **identity** (paquete) que devuelva señales conocidas + corroboración del pool + reglas de decisión, integrado automáticamente en el scan de CLI/Oracle.

---

## 1. Request del match

Nuevo endpoint: `POST /api/intelligence/match` `[DECISIÓN: endpoint nuevo vs extender /query — recomendado: endpoint nuevo; /query queda intacto para compatibilidad]`.

```jsonc
{
  "contentId": "sha512:<64hex>",          // REQUERIDO — canónico vía normalizeIntegrity (mismo contrato que /query)
  "identity": {                            // OPCIONAL pero recomendado — validado como en contribute (validateIdentity)
    "ecosystem": "npm",                    // [a-z0-9._-], ≤32
    "package": "foo",                      // ≤128, trimmed
    "version": "1.2.4",                    // OPCIONAL (ausente → 'ANY' en el index)
    "packageHash": "sha512:..."            // OPCIONAL — hash del artefacto físico actual
  },
  "signals": ["install_script", "network"], // OPCIONAL — signals del scan ACTUAL (taxonomía cerrada, ≤32; server los canonicaliza)
  "scannerVersion": "1.0.0",               // OPCIONAL — para needsRevalidation
  "maxAgeMs": 0                             // OPCIONAL — solo >0 finito (TTL del veredicto)
}
```

- Auth: sesión Supabase o `Authorization: Bearer <sntl_*>` — `resolveIntelligenceCaller`.
- Gate de plan: `assertLookupCapability` (misma capability `content_intel_lookup` que /query).
- Rate limit `[DECISIÓN]`: recomiendo espejar el sliding-window de contribute (10/min por `mode:subjectId`). El match hace lecturas del pool por request.
- **Nunca escribe:** el match es 100% read-only. No toca el pool ni los records.

---

## 2. Response del match (contrato exacto)

HTTP 200:

```jsonc
{
  "state": "NO_MATCH",                      // ver §3
  "decisiveState": "MALICIOUS",             // 'KNOWN_SAFE'|'SUSPICIOUS'|'MALICIOUS'|null — veredicto conocido
  "contentId": "sha512:...",
  "revoked": false,                          // canonical REVOKED (depublished) — trato especial, ver §3

  "contentIdLevel": {                        // nivel artefacto (manifest bytes), base = queryContentIntel
    "found": true,
    "verified": false,                       // SRI-pinned (identidad bien formada)
    "usable": false,                         // verified && !needsRevalidation(scannerVersion, maxAgeMs)
    "verdict": "SUSPICIOUS" | null,
    "confidence": 0.62 | null,
    "signature": "64hex" | null,             // HMAC del record canónico (integridad e2e, la valida el cliente)
    "reason": "not_decisive" | "scanner_mismatch" | "ttl_expired" | "revoked" | "invalid" | null,
    "historyLength": 3 | null                // evidencia histórica del record (EvidenceSnapshot count)
  },

  "identityLevel": null | {                  // presente solo si identity vino en el request
    "packageIdentity": "npm/foo@1.2.4",
    "identityKnown": true,                   // ≥1 observación en el pool para esta identity
    "observations": 3,                       // filas del pool
    "distinctContributors": 2,               // contributor_hash distintos (nunca los hashes)
    "artifacts": 2,                          // content_id distintos
    "corroborated": true,                    // decideCanonicalUpgrade sobre el pool (ver §3)
    "corroboratedState": "MALICIOUS" | null,
    "knownSignals": ["install_script", "network"],   // unión de signals de las observaciones
    "maxRisk": "critical",                   // banda máxima del pool
    "firstSeen": 1754035200000,              // ms epoch (agregado, no por-usuario)
    "hasCurrentArtifact": true               // el contentId del request ya está en el pool para esta identity
  },

  "match": {
    "knownSignals": ["install_script", "network"],   // unión: contentIdLevel (si record) + identityLevel
    "newBehaviorSignals": ["credential_access"],     // (signals del request) ∖ knownSignals
    "sharedEvidence": null | {                        // SOLO agregados despersonalizados
      "observations": 3,
      "distinctContributors": 2,
      "artifacts": 2,
      "riskBand": "critical",
      "corroborated": true,
      "decisiveState": "MALICIOUS",
      "firstSeen": 1754035200000
    }
  }
}
```

HTTP no-200: `400` (body/malformed), `401`/`403`, `429` (quota/rate con `Retry-After`), `503` (content-intel disabled). Mismos códigos que /query y /contribute.

---

## 3. Semántica de los estados (anclada, sin umbrales inventados)

Corroboración = **exactamente** la condición de `decideCanonicalUpgrade` (`content_intel_evidence.ts:206`): para un estado decisivo (KNOWN_SAFE/SUSPICIOUS/MALICIOUS), ≥ `MIN_CORROBORATION` (2) **contribuidores distintos** (hashed), con evidencia **no vacía** (`alerts+deltas > 0`). El match la replica read-only sobre el pool (mismo criterio, sin mutar nada).

Resolución del `state` (orden):

1. **`MALICIOUS`** ⇔ pool corroborado sobre `MALICIOUS` **y** canonical (si existe) `state === 'MALICIOUS'` y no REVOKED.
   - Condición fuerte, como se pidió: **verdicto basado en evidencia (canonical) + corroboración independiente**. Un único contribuidor que reporta MALICIOUS NO produce MALICIOUS (queda OBSERVED). Un MALICIOUS legacy (pre-pool, migrado con contribuidor sintético) tampoco (un solo contribuidor real no corrobora).
2. **`CORROBORATED`** ⇔ pool corroborado sobre cualquier estado decisivo (KNOWN_SAFE/SUSPICIOUS/MALICIOUS) — `decisiveState` lleva el veredicto. **CORROBORATED ≠ MALICIOUS**: un SUSPICIOUS corroborado es CORROBORATED con `decisiveState: "SUSPICIOUS"`.
3. **`OBSERVED`** ⇔ (canonical decisivo y verificado) o (≥1 observación en el pool para contentId o identity) sin cumplir corroboración. **OBSERVED ≠ malicioso**: es "ya lo vimos, sin corroboración independiente".
4. **`NO_MATCH`** ⇔ sin canonical (o canonical UNKNOWN/SCANNING) y sin observaciones en el pool para contentId ni identity. **NO_MATCH ≠ seguro**: es "no hay conocimiento compartido"; el scan hace análisis completo.

`revoked: true` (canonical REVOKED) ⇒ el `state` **no** puede ser MALICIOUS (nunca se sirve MALICIOUS para contenido revocado). El llamador trata contenido revocado como no confiable, sin importar historial previo.

`decisiveState` (eje ortogonal al `state`): estado corroborado si CORROBORATED/MALICIOUS; si no, verdict del canonical; si no, `null`. Esto permite que KNOWN_SAFE quepa en el ladder: un KNOWN_SAFE verificado por SRI es OBSERVED con `decisiveState:"KNOWN_SAFE"` y `usable:true` → el scanner puede omitir análisis redundante (semántica de cache hit existente), sin marcarlo como amenaza.

---

## 4. Evidencia compartida vs exclusivamente local

**Shared intelligence (se devuelve en el match):**
- `packageIdentity` (`ecosystem/package@version`)
- `decisiveState` + `state` + `revoked`
- `knownSignals` / `newBehaviorSignals` (taxonomía cerrada)
- Agregados: `observations`, `distinctContributors`, `artifacts`, `riskBand`, `firstSeen`
- Si hay hit a nivel contentId: `verdict`, `confidence`, `signature` (HMAC), `historyLength`

**Nunca se devuelve:** contentIds de otras observaciones, `contributorHash` (solo conteos), `evidence_json`/alerts/deltas de otros clientes, rutas/archivos/PRs/repos, ningún dato de usuario. La evidencia compartida es **comportamiento despersonalizado** (señales + agregados), no hallazgos crudos ajenos.

**Exclusivamente local (pertenece al scan del PR actual):** ruta/archivo/línea/hunk, snippet, `package.json → dependencies.foo`, `node_modules/...`, contexto del diff, y la evidencia técnica del finding actual. Estas siguen el TTL de ground truth (14 días). El pool jamás recibe rutas ni referencias a PRs.

---

## 5. Cuándo un match evita o reduce análisis

Regla rectora: **history amplifies evidence; history never substitutes evidence.**

- **Fast-path (skip de re-análisis)** — solo si se cumplen TODAS:
  - `state === 'MALICIOUS'` **y**
  - `contentIdLevel.verified === true` (SRI-pinned) **y**
  - `contentIdLevel.usable === true` (no vencido, scanner version ok) **y**
  - `identityLevel.hasCurrentArtifact === true` (el artefacto actual ya está en el pool bajo esta identity) **y**
  - `signature` válida.
  - Resultado: adjuntar la inteligencia compartida al finding, recomendación BLOCK, sin repetir análisis pesado. El finding local (ubicación en este PR) **siempre** se genera.
- **Verificación dirigida (nunca ciego)** — cuando `state === 'MALICIOUS'` pero **NO** `hasCurrentArtifact` (identity conocida, artefacto físico no visto antes): la identidad `package@version` **no implica bytes idénticos**. Se debe verificar el artefacto actual (análisis local o remote-scan, comparar contentId/fingerprint/packageHash) **antes** de aplicar la recomendación. La evidencia compartida se adjunta como conocimiento de comportamiento, no como veredicto directo sobre el artefacto nuevo.
- **CORROBORATED** → análisis normal pero contextualizado: anotar con señales conocidas; si `newBehaviorSignals ≠ ∅` → tratar como comportamiento nuevo y contribuir (§8).
- **OBSERVED / NO_MATCH** → análisis completo, sin reducción. NO_MATCH: si el scan produce evidencia nueva → contribuye (primer evento de un ataque).

---

## 6. Errores y degradación

- Falla del match (401/403/429/503/red) ⇒ **fail-open local**: se omite el bloque de inteligencia compartida, el resultado del scan es el análisis local, sin downgrade del veredicto local ni del estado del PR. Nunca se bloquea un scan porque falló el match.
- (Nota: difiere del `enrichContentIntel` actual de Oracle, que es fail-closed en 401/403 para no servir veredictos degradados. El match es una capa de enriquecimiento opcional; el veredicto local del scan manda.)

---

## 7. Cuándo una observación nueva contribuye

Puerta = **`applyContribution` existente, sin cambios** (`content_intel_contribution.ts:299`). Reglas ya implementadas que el contrato adopta:

- Contribuye **solo evidencia nueva**: distinto fingerprint (sha256 canónico de `{alerts,deltas}`) o distinto estado o primer contentId — si no, es `duplicate` no-op.
- Nunca se acepta para records `verified:true` ni REVOKED.
- Solo upgrades por rango (downgrades rechazados); si la evidencia es más débil que el canonical → `downgrade-rejected`.
- Corroboración incompleta → la observación sobrevive en el pool (`pending-corroboration`), el canonical no se mueve.
- El subjectId se resuelve server-side y se hashea; el request de contribute jamás lleva identificadores crudos.

**Regla del contrato:** después de un match, el cliente contribuye **si y solo si** el scan actual produjo evidencia nueva (fingerprint nuevo / signals nuevas / estado nuevo). El `newBehaviorSignals` del match y la duplicación del fingerprint son la señal; la decisión final la toma `applyContribution`. La contribución es best-effort (fire-and-forget, como ya hace Oracle) y gated por capability `contribute`.

---

## 8. TTL de datos del usuario

- **Datos de usuario (ground truth):** 14 días (`retention.ts:23-30`) — scanResults/findings/prOutcomes. N3.3 **no agrega** persistencia de datos de usuario ni extiende esta retención.
- **Pool (inteligencia despersonalizada):** retención larga **justificada solo porque no contiene datos de usuario** (sin manifest, sin rutas, sin PR/repo, sin usuario; contribuidores sha256). El contrato exige que el request de contribute y el de match **no incluyan** rutas/PRs/identificadores de usuario (ya garantizado por `validateContribution`; se replica en la validación del match).
- **Veredicto canónico:** TTL lógico 7 días (`content_intel.ts:34`) aplica a `contentIdLevel.usable` vía `needsRevalidation(maxAgeMs)` — el match respeta `maxAgeMs` exactamente como /query.
- **El match nunca devuelve** nada que permita reconstruir datos de otro cliente (solo agregados + taxonomía cerrada + identity). La superficie admin (`/api/admin/content-intel-dashboard`) sigue siendo el único lugar de inteligencia completa.

---

## 9. `package@version` conocido pero `packageHash`/artefacto diferente

`identityLevel.hasCurrentArtifact` es el discriminador:
- `identityKnown: true` + `hasCurrentArtifact: true` → el artefacto físico actual ya está en el pool bajo esta identity → el veredicto conocido es aplicable (fast-path §5).
- `identityKnown: true` + `hasCurrentArtifact: false` → **desajuste de artefacto**: se conocen el comportamiento (señales) y el veredicto **de otros artefactos** con la misma identity, pero NO de este. El match adjunta el conocimiento como contexto y exige verificación del artefacto actual (§5, verificación dirigida). Nunca se recomienda BLOCK basado solo en identity.
- El `packageHash` del request (cuando el cliente lo manda) se compara contra los `packageHash` del pool; si difiere, `hasCurrentArtifact: false` incluso si el contentId no figura.

---

## 10. Señales conocidas pero evidencia nueva

- `knownSignals` = unión de señales de las observaciones del pool (contentId y/o identity).
- `newBehaviorSignals` = `(signals del request) ∖ knownSignals` — señal de comportamiento **no atribuido antes** a este paquete. Es un hint, no un juicio.
- El scan que trae señales nuevas + evidencia (fingerprint) nueva **contribuye** (§7). La observación queda en el pool con esas señales (el pool guarda signals por observación), ampliando `knownSignals` para futuros matches.
- Resultado visible al usuario: "Known dependency — new behavior observed" (se adjuntan señales conocidas + las nuevas), sin inventar correlación: las señales describen comportamiento del artefacto, la corroboración sigue exigiendo contribuidores distintos.

---

## 11. Comportamiento de los clientes

**CLI** (`sentinel-cli`):
- En `scan`/`verify-pkg`/`audit-deps`: tras el análisis local, computar identity + signals (pipeline N3.2 ya existente), llamar a `match` (si capability `content_intel_lookup`).
- Fusionar: si `state === 'MALICIOUS'` → anotar finding "Known malicious dependency" + bloque de inteligencia compartida + BLOCK; CORROBORATED → anotar con señales; OBSERVED → nota contextual; NO_MATCH → nada.
- Si hay evidencia nueva → `contribute` best-effort (capability `contribute`). Cualquier error → degrada a local-only.
- Caché local de match `[DECISIÓN]`: diferida (patrón trust_cache 7d) — no en esta iteración.

**Oracle** (`sentinel-oracle`):
- En `runIntelAnalysis`, tras el análisis de tarball, llamar a `match` y fusionar el resultado en el `IntelReport` (anotación de dependencias, sin cambiar el scoring existente).
- `enrichContentIntel` existente puede usar la corroboración del match (subir veredicto solo si el pool corrobora el mismo estado; nunca bajar). Fail-closed actual se mantiene para el enrich.

---

## 12. Telemetría `[DECISIÓN]`

Recomendado: extender `content_intel_lookup_telemetry` (misma tabla `intel_lookup_stats`) con contadores de match: `matches`, `byState {NO_MATCH,OBSERVED,CORROBORATED,MALICIOUS}`, `newBehavior`, `artifactMismatch`, `usableHits`. Alternativa: tabla nueva. Recomendado: extender (sin schema nuevo).

---

## 13. Orden de implementación

1. **N3.3A — Contrato** (este documento, ratificar `[DECISIÓN]`).
2. **N3.3B — Cloud:** `src/lib/scanner/content_intel_match.ts` (módulo puro read-only: resolución de estado + `sharedEvidence` + `newBehaviorSignals`, testeable con datasets sintéticos) + ruta `/api/intelligence/match` (mismo auth/gate/validación) + telemetría + tests.
3. **N3.3C — CLI:** `src/cli/cloud/match.ts` (`fetchMatch`) + integración en `scan` + tests.
4. **N3.3D — Oracle:** cliente match + fusión en `IntelReport` + tests.
5. **UI Admin** (posterior): consumir `/api/admin/content-intel-dashboard`; posible panel de "match distribution" con la telemetría de §12.

---

## 14. Puntos a ratificar `[DECISIÓN]`

1. Endpoint nuevo `/api/intelligence/match` (recomendado) vs extender `/query`.
2. Regla fuerte de `MALICIOUS` = canonical MALICIOUS **y** pool corroborado sobre MALICIOUS (recomendado: sí).
3. Rate limit del match: espejar 10/min de contribute (recomendado: sí).
4. Telemetría: extender lookup telemetry (recomendado) vs tabla nueva.
5. `[Opcional]` Caché local de match en CLI (diferido).
6. Confirmar que `signals` viajan en el request del match (para `newBehaviorSignals`) — recomendado: sí.
