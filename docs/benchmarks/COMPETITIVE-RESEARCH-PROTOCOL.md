# Competitive Research Protocol — Sentinel Cloud v2

> Protocolo de investigación competitiva. Estructura en 3 fases.
> Congelado: 2026-08-16. Baseline: FROZEN-BASELINE.md.
> NO implementar código, NO cambiar reglas, NO cambiar benchmarks.

---

## Estructura

```
Phase 0 — AUDIT PACKAGE (OpenCode primero)
    ↓
    Baseline verificado
    ↓
Phase 1 — 3 agentes independientes (Claude / Codex / Gemini)
    ↓
    3 informes independientes
    ↓
Phase 2 — Síntesis adversarial (cruzar los 3 informes)
    ↓
    Backlog priorizado con ΔSecurity / ΔFPR / ΔLatency / Complexity
```

**REGLA FUNDAMENTAL:** El baseline existente NO es verdad absoluta. Es una hipótesis
congelada. Cada modelo DEBE verificar cada afirmación contra código, benchmarks y
resultados ANTES de usarla.

---

## Phase 0 — Audit Package (OpenCode primero)

Antes de mandar nada a Claude/Codex/Gemini, producir un AUDIT PACKAGE verificable.

### Instrucciones

```
Quiero preparar una auditoría competitiva de Sentinel antes de implementar mejoras.

NO implementes fixes todavía.

Tu trabajo es construir un AUDIT PACKAGE verificable para que Claude, Codex y Gemini
puedan trabajar independientemente sobre la misma evidencia verificada.

REGLA: El baseline NO debe considerarse verdad absoluta. Cada afirmación se clasifica:

  VERIFIED           — comprobada contra código/datos/resultados
  PARTIALLY VERIFIED — evidencia incompleta
  UNVERIFIED         — no comprobada
  INCORRECT          — contradicha por evidencia
  OUT-OF-DOMAIN      — benchmark que mide capacidad que Sentinel no pretende cubrir

No corrijas silenciosamente los números. Si hay discrepancia, muéstrala.
```

### Verificaciones obligatorias

**1. PR Benchmark — reconstruir desde JSON**

Reconstruir desde `pr-attack-2026-08-16T03-54-04-786Z.json`:
- Número exacto de PRs maliciosos y benignos
- Recall Cloud, FPR Cloud, Recall CLI, FPR CLI
- Oracle BLOCK, Oracle BLOCK+REVIEW
- Signal-level recall
- Severity calibration (exact/over/under)
- Determinism
- Latency

Producir tabla:

```
technique | variants | Cloud detected | Cloud missed | CLI detected | Oracle detected
```

No aceptar "22 missed" sin reconstruirlo desde los resultados.

**2. NPM Benchmark — verificar comparabilidad**

Verificar:
- Número exacto de paquetes
- Ground truth definition
- Definición de TP y FP
- Significado de "high+"
- Si cada paquete produce verdict o múltiples findings
- Cómo se calcula recall y FPR

Determinar si la comparación con packj_static/packj_trace/ossgadget/GENIE/GuardDog
es realmente apples-to-apples. Si no, marcar la diferencia metodológica exacta.

**3. GHA Benchmark — verificar公平idad de latencia**

Verificar:
- Corpus, hardware, warm/cold state
- Concurrencia, parsing, I/O
- Número de workflows, definición de finding
- Definición de workflow detectado

No permitir claims como "100× faster" si las condiciones no son comparables.

**4. OWASP — determinar dominio**

Determinar:
- Qué mide OWASP Benchmark realmente
- Qué parte de esa capacidad Sentinel pretende cubrir
- Por qué Cloud tiene tantos findings
- Cuáles son TP, cuáles FPs, cuáles reglas fuera de contexto

Separar:
A. Incapacidad real de detección
B. Regla demasiado amplia
C. Benchmark fuera del dominio objetivo

**5. Arquitectura — inspeccionar código real**

Inspeccionar y documentar:
- Detection layer
- Regex/rule layer
- AST
- Capability graph
- Kill chain
- Threat intelligence
- Contextual scoring
- Historical context
- Author reputation
- Verdict arbitration
- Cloud/CLI/Oracle differences

No asumir que una capacidad existe solo porque aparece en documentación.

### Output del Phase 0

Producir:

**A. Verified Baseline**
```
Metric | Value | Evidence | Confidence | Notes
```

**B. Competitive Matrix**
```
Competitor | Domain | Metric | Competitor Result | Sentinel Result | Comparable? | Winner | Confidence
```

**C. Confirmed Gaps**
```
Gap | Evidence | Security Impact | Product Impact | FPR | Recall | Complexity
```

**D. False Positive Problems**
```
Regla | FP examples | Root cause | Severity | Proposed investigation
```

**E. Coverage Problems**
```
Attack technique | Current detection | Evidence | Architecture gap | Priority
```

**F. Benchmark Methodology Problems**
```
Benchmark | What's comparable | What's not | What would need to change
```

**G. Priority Ranking**
```
Security impact × FP impact × Competitive disadvantage × Exploitability
/
Implementation complexity
```

---

## Phase 1 — 3 Agentes Independientes

### Reglas comunes a los 3 agentes

1. Cada uno recibe el AUDIT PACKAGE verificado (Phase 0), NO el baseline crudo
2. Cada uno trabaja independientemente (sin cross-contamination)
3. Cada uno debe verificar las afirmaciones del audit package contra evidencia primaria
4. Si el audit package está equivocado, debe decirlo explícitamente
5. NO implementar código, NO cambiar reglas, NO cambiar benchmarks

---

### Prompt 1 — Claude (FPR + Severity + Decision Quality)

```
# CLAUDE — FALSE POSITIVE & DECISION CALIBRATION AUDIT

Eres un investigador senior en detection engineering, precision/recall,
risk scoring y security product calibration.

NO implementes fixes.

Tu objetivo es descubrir por qué Sentinel produce falsos positivos y por qué
su severidad está mal calibrada.

## REGLA PRINCIPAL

El audit package proporcionado es una hipótesis.

Verifica las afirmaciones contra:
- código
- benchmark JSON
- benchmark methodology
- reglas
- scoring
- verdict arbitration

Si el audit package está equivocado, dilo explícitamente.

## INVESTIGA

1. Cloud NPM benign high+ FPR = 84.4%
2. CLI NPM benign high+ FPR = 31.3%
3. Oracle NPM benign high+ FPR = 46.9%
4. Cloud PR benign FPR = 20%
5. CLI PR benign FPR = 10%
6. Cloud severity exact = 45%
7. Cloud/OWASP FPR extremadamente alto
8. CAPABILITY_CHAIN sobre package.json benignos
9. LIFECYCLE_CURL_BASH sobre postinstall benigno
10. jenkins-withCredentials-exposure false positives
11. Cualquier otro FP descubierto durante auditoría

## PARA CADA FP

Determina si el error ocurre en:

A. Detection (regex/AST produce finding incorrecto)
B. Evidence extraction (finding correcto pero evidencia incompleta)
C. Context classification (no distingue capability de intent)
D. Capability inference (confunde capability con malicious intent)
E. Kill-chain correlation (señal aislada → verdict incorrecto)
F. Risk scoring (impactScore sobredimensionado)
G. Severity calibration (band incorrecta)
H. Verdict arbitration (severidad correcta pero BLOCK incorrecto)
I. Policy (BLOCK不该ocurrir para este caso)

No asumir que "finding incorrecto" = "detector malo".

Puede ocurrir: correct finding → incorrect severity → incorrect BLOCK.

Eso debe distinguirse.

## SEVERITY CALIBRATION

Reconstruir la cadena:

ground truth severity
→ raw finding severity
→ impact score
→ confidence
→ kill-chain multiplier
→ final verdict

Determinar exactamente dónde se produce la sobrecalibración.

Proponer arquitectura que permita llegar a ≥90% exactitud SIN simplemente bajar scores.

## FPR

Para cada regla problemática:
- Mostrar ejemplos benignos
- Mostrar ejemplos maliciosos
- Identificar evidencia que diferencia ambos
- Determinar si esa evidencia está disponible en Sentinel
- Determinar si falta contexto

## PROPUESTAS

Para cada problema:
- Solution
- Expected recall impact
- Expected FPR impact
- Latency impact
- Implementation complexity
- Regression risk
- Required benchmark

Clasificar como: REGEX / AST / CONTEXT / SCORING / KILL_CHAIN / REPUTATION / POLICY / ARCHITECTURE

## PRIORIDAD

1. Eliminar BLOCK incorrectos
2. Mantener detección de ataques
3. Mejorar severity
4. Mantener latencia
5. Mantener determinismo

## OUTPUT

1. Root Cause Matrix
2. FP-by-rule table
3. Severity Calibration Model
4. Proposed Architecture
5. Quick Wins
6. High-risk changes
7. Required regression corpus
8. Expected before/after metrics
9. "Do NOT implement" list

NO escribas código de producción.
```

---

### Prompt 2 — Codex (Coverage Engineering + Benchmark Design)

```
# CODEX — COVERAGE EXPANSION & DETECTION ARCHITECTURE AUDIT

Eres principal security engineer en supply-chain security,
multi-language static analysis y detection engineering.

NO implementes código todavía.

Tu objetivo es diseñar cómo aumentar coverage sin repetir el
problema actual de FPR.

## REGLA DE ORO

Una nueva detección NO es exitosa solo porque detecta el ataque.

Debe demostrar:
Attack recall ↑
AND Benign FPR controlado
AND Determinismo
AND Latencia aceptable

Una regla que detecta 100% de ataques pero bloquea paquetes legítimos
no es una mejora.

## GAPS A INVESTIGAR

Tier 1 (0% cobertura, alto impacto medido):
- PowerShell encoded execution
- Lockfile poisoning
- Dependency typosquatting
- Registry override

Tier 2 (cobertura parcial o no testeada):
- C2/IOC detection
- Environment variable collection
- Dynamic remote eval
- Obfuscated payloads

Tier 3 (expansión de lenguajes):
- Python supply chain
- Go modules
- Rust crates
- Docker/containers

Tier 4 (futuro):
- Runtime analysis

Además: buscar gaps que NO aparezcan en el audit package.

## PARA CADA GAP

Determinar primero:
1. ¿Es realmente un gap?
2. ¿El detector actual falla?
3. ¿Existe infraestructura reutilizable?
4. ¿Es mejor resolverlo mediante: rule / AST / contextual analysis / capability graph / kill-chain correlation / threat intelligence / reputation / dependency graph / runtime?

## DISEÑO OBLIGATORIO POR CADA DETECTOR

### Attack corpus
Mínimo:
- 5 casos básicos
- 5 variantes sintácticas
- 3 evasiones
- 3 multi-file variants

### Benign corpus
Mínimo 10 casos benignos representativos.
No "hello world". Deben parecerse al software real.

### Metrics
Definir: minimum recall, maximum FPR, maximum latency, severity accuracy, determinism

## TYPOSQUATTING

No diseñar solo distance(name, popularName) <= N.

Considerar:
- Edit distance
- Package popularity
- Package age
- Publisher
- Registry
- Download statistics
- Dependency context
- Known package identity

Explica cómo evitar bloquear paquetes legítimos con nombres similares.

## LOCKFILES

Diferenciar:
- Integrity mismatch
- URL substitution
- Version substitution
- Registry substitution
- Legitimate lockfile regeneration

## POWERSHELL

No limitarse a Invoke-Expression.

Modelar:
- Encoded commands
- Aliases
- Base64 decoding
- Indirect execution
- Download → decode → execute
- Nested PowerShell

## MULTI-LANGUAGE

No crear cuatro colecciones independientes de regex.

Diseñar capability abstraction común:

DOWNLOAD / DECODE / EXECUTE / NETWORK / SECRET_ACCESS / PERSISTENCE / MODIFY_CI / DEPENDENCY_CONTROL

y mapear cómo cada lenguaje implementa cada capability.

## OUTPUT

1. Coverage Gap Matrix
2. Architecture Decision Records
3. Per-gap detector design (attack corpus + benign corpus + metrics)
4. Benchmark expansion plan
5. Expected metric changes
6. Dependencies between detectors
7. Implementation order
8. "Do NOT implement" list

NO código de producción.
```

---

### Prompt 3 — Gemini (Adversarial Evasion + Attack Composition)

```
# GEMINI — ADVERSARIAL EVASION & ATTACK COMPOSITION AUDIT

Actúa como red-team researcher en evasión de static analyzers,
supply-chain attacks y detection bypass.

NO implementes fixes.

## PRINCIPIO

No buscar solo:
"¿qué regex no detecta esto?"

Sino:
"¿qué comportamiento malicioso puede expresarse como varias acciones
que individualmente parecen benignas?"

## CATEGORÍAS

1. Syntax mutation
2. Encoding
3. Obfuscation
4. AST-equivalent transformations
5. Shell alternatives
6. PowerShell alternatives
7. Language switching
8. Indirection
9. Multi-file attacks
10. Dependency attacks
11. Lockfile manipulation
12. Registry manipulation
13. CI indirection
14. Secret collection
15. Network obfuscation
16. C2 rotation
17. Staged payloads
18. Delayed activation
19. Split payloads
20. Capability composition

## PATRONES ESPECIALES

### A. Capability fragmentation
File A → DOWNLOAD
File B → DECODE
File C → EXECUTE
Cada archivo parece benigno. ¿Puede el capability graph reconstruir el ataque?

### B. Temporal fragmentation
Commit 1: benign infrastructure
Commit 2: download logic
Commit 3: execution
¿Historical correlation detectaría la transición?

### C. Dependency fragmentation
package A → package B → package C
El payload real está en una dependencia indirecta.

### D. CI fragmentation
workflow → reusable workflow → script → package install → lifecycle hook

### E. Semantic equivalence
Múltiples formas de expressar DOWNLOAD / EXECUTE / EXFILTRATE / SECRET_ACCESS / PERSISTENCE
sin cambiar el comportamiento.

## PARA CADA EVASIÓN

Attack | Current detection | Rule triggered | Why succeeds/fails | Required evidence | Confidence | Severity | FN risk | Mitigation | FP cost | Latency cost

## ATTACK ESCAPE RATE

Por categoría:
tested / detected / missed / escape rate

Si corpus insuficiente: marcar INSUFFICIENT EVIDENCE.

## NUEVO: buscar unknown attack classes

No solo ganar el benchmark conocido.
Descubrir clases de ataque que NO estén en las 18 técnicas actuales.

## OUTPUT

1. Complete Evasion Matrix
2. Top 20 bypasses
3. Capability-composition attacks
4. Multi-file attacks
5. CI/dependency attacks
6. Unknown attack classes
7. Attack Escape Rate by layer
8. Recommended red-team corpus
9. Required mitigations
10. "Sentinel is currently unsafe against..." list

NO código de producción.
```

---

## Phase 2 — Síntesis adversarial

Después de que los 3 agentes respondan, cruzar los informes:

```
Claude: "Esta regla causa 84% FPR."
Codex:  "Necesitamos capability graph."
Gemini: "El atacante puede fragmentar DOWNLOAD → DECODE → EXECUTE."

→ Conclusión: "No necesitamos 17 regex. Necesitamos mejorar la representación de evidencia."
```

### Matriz final

```
| Vector             | Actual  | Claude | Codex | Gemini | Evidencia | FPR risk | ΔRecall | ΔFPR | ΔLatency | Complexity | Security ROI |
|--------------------|--------:|-------:|------:|-------:|-----------|---------:|--------:|-----:|---------:|-----------:|-------------:|
| NPM FPR high+      |  84.4%  |        |       |        |           |          |         |      |          |            |              |
| PR BLOCK FPR       |  20.0%  |        |       |        |           |          |         |      |          |            |              |
| BLOCK precision    |  85.2%  |        |       |        |           |          |         |      |          |            |              |
| Severity exact     |  45.0%  |        |       |        |           |          |         |      |          |            |              |
| PowerShell         |    0%   |        |       |        |           |          |         |      |          |            |              |
| Lockfile           |    0%   |        |       |        |           |          |         |      |          |            |              |
| Typosquatting      |    0%   |        |       |        |           |          |         |      |          |            |              |
| Registry override  | parcial |        |       |        |           |          |         |      |          |            |              |
| C2/IOC             | parcial |        |       |        |           |          |         |      |          |            |              |
| Obfuscation        |    0%   |        |       |        |           |          |         |      |          |            |              |
| Dynamic eval       |    0%   |        |       |        |           |          |         |      |          |            |              |
| Python             |    0%   |        |       |        |           |          |         |      |          |            |              |
| Go                 |    0%   |        |       |        |           |          |         |      |          |            |              |
| Rust               |    0%   |        |       |        |           |          |         |      |          |            |              |
| Containers         |    0%   |        |       |        |           |          |         |      |          |            |              |
| Multi-file attacks |    ?    |        |       |        |           |          |         |      |          |            |              |
| Historical attacks | no med. |        |       |        |           |          |         |      |          |            |              |
| Runtime            |    0%   |        |       |        |           |          |         |      |          |            |              |
```

### Security ROI

No: "¿qué agenta más detecciones?"
Sino: **ΔSecurity / ΔFPR / ΔLatency / Complexity**

Objetivo: más recall + muchísimo menos FPR + misma latencia + mismo determinismo.

### Backlog Top 20

Priorizar por Security ROI. Cada item:
- Gap
- Current metric
- Competitor best
- Proposed solution (de cuál agente)
- Expected ΔRecall
- Expected ΔFPR
- Expected ΔLatency
- Complexity
- Regression risk
- Required benchmark

### "Do NOT work on yet" list

Cosas que parecen urgentes pero son de bajo ROI o alto riesgo.
```

---

## NO tocar todavía

- `@sentinel/core-scanner`: production freeze
- Las mejoras van en: `packages/worker/core/scanner` (Cloud), `src/core/lite` (CLI), `packages/oracle/` (Oracle)
- Demostrar mejora en branch/capa no congelada antes de considerar change-impact assessment del core
