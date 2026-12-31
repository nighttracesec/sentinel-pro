# SENTINEL CLOUD — INVESTIGATION ENGINE V5.1 SPECIFICATION & AUDIT REVIEW
## FASE: RESPONSE INTELLIGENCE & REPORT CONSISTENCY (REVISED NORMATIVE SPECIFICATION)

**Document Reference**: `docs/audits/INVESTIGATION_RESPONSE_V5_1_REVIEW.md`  
**Revision**: 2.0 (Post-Adversarial Architectural Review & Correction)  
**Date**: November 10, 2026  
**Auditor / Architect**: Antigravity (Google DeepMind Advanced Agentic Coding)  
**Evaluation Target**: DFIR Investigation Dossiers for SCENARIO_4 (SSH Key) & SCENARIO_5 (Container Escape / Host Shadow)  
**Compliance Enforced**: No modifications to Sentinel Runtime; no enforcement activated (`observe-only`); no host actions; no deployments, commits, or git pushes prior to formal specification approval.

---

## 1. Executive Summary & Epistemic Audit

Investigation Engine v5 introduced an essential breakthrough: **the rejection of unproven causality**. By detecting `PROCESS_IDENTITY_CONFLICT`, Cloud refused to uncritically bind independent kernel events into a single attacker narrative.

Following adversarial review, version **v5.1** is refined to resolve fundamental design oversights in process identity, action lifecycles, operational playbooks, and evidence integrity:

1. **Decoupling Identity, Genealogy, and Causality**:
   - `SAME_PROCESS` demonstrates common actor execution, **never behavioral causality**.
   - `VERIFIED_PARENT_CHILD` demonstrates genealogical lineage, **never causality of a specific payload**.
   - Temporal sequence indicates chronological proximity, **never causality**.
2. **True Tetragon v1.8.0 Identity Contract**:
   - Decoupled `Process.pid` (host namespace PID) from `Container.pid` (container namespace PID).
   - `exec_id` is an in-cluster execution tracker (base64-encoded composite), **not a cryptographic signature or tamper-proof guarantee**.
   - Removed PPID stability as a requirement for `SAME_PROCESS`, recognizing legitimate Linux reparenting (`init`/`systemd`/subreaper).
3. **Audited Evidence Ledger Cryptography**:
   - Replaced conjectured formulas with the **actual length-prefixed, domain-separated SHA-256 chain** implemented in `sentinel-runtime/src/evidence.js`.
   - Formally designated the ledger as a **hash chain**, strictly rejecting inaccurate "blockchain" or "Merkle tree" labels.
4. **Action Lifecycle Completeness**:
   - Standardized on **7 primary sequential states** and **7 alternative/terminal states** with idempotency keys and pre/post-execution intent persistence.
5. **Operational DFIR & Business Impact Context**:
   - Added Asset Criticality, Workload Ownership, Threat Intel Provenance, and Business Impact Assessment.

---

## 2. Change Control & Architectural Corrections (v5.0 → v5.1)

| Area | v5.0 / Draft v5.1 Flaw | v5.1 Normative Correction | Ground Truth Source |
|---|---|---|---|
| **Identity vs Causality** | Assigned `causal_relations_validated: 1` to `SAME_PROCESS` and `PARENT_CHILD`. | Replaced with independent metrics: `same_process_attributions`, `verified_parent_child_links`, `causal_relations_validated: 0`. | Epistemic causality requires direct payload/dataflow proof, not just actor coincidence. |
| **PPID Stability** | Required invariant PPID for `SAME_PROCESS`. | Removed PPID requirement. Process identity is `(host_id, boot_id, host_pid, exec_id, process_start_time)`. PPID is genealogical metadata subject to reparenting. | Linux Kernel `prctl(PR_SET_CHILD_SUBREAPER)` & POSIX orphan handling. |
| **Tetragon PID Namespace** | Conflated host and container PIDs under generic `pid`. | Explicitly separate `Process.pid` (`host_pid`) and `Container.pid` (`container_pid`), mapped to `Namespaces.pid.inum`. | Tetragon v1.8.0 Proto (`tetragon.proto`, lines 38 & 100). |
| **exec_id Semantics** | Described `exec_id` as "cryptographically secure". | Reclassified as a unique execution identifier composed of cluster node, kernel timestamp, and host PID. No cryptographic authenticity implied. | Tetragon Architecture Spec (`cilium/tetragon`). |
| **Temporal Window** | Hardcoded universal $\Delta t < 60\,\text{s}$. | Correlation windows are declared per detection rule (`correlation_window_ms`), factoring in clock quality and event order. | FSM Detector Engine Contracts. |
| **Action Lifecycle** | Miscounted states (stated 8, listed 9). | Formalized into **7 Primary States** + **7 Alternative/Terminal States**. | Cisco XDR / IBM QRadar SOAR Lifecycle Standard. |
| **REC-01 Diagnostics** | Recommended live `ps` on synthetic PIDs in production hosts. | Synthetic scenarios emit `VALIDATE_SYNTHETIC_FIXTURE_AND_NORMALIZATION`. Historical analysis queries saved process snapshots, not transient live PIDs. | Linux PID recycling & Synthetic Benchmarking Rules. |
| **REC-02 Rollback** | Proposed restoring potentially exposed private key. | Strictly forbidden. Rollback of key rotation revokes old key and preserves availability using the newly issued key pair. | NIST SP 800-57 Part 1 Rev. 5 (Key Management). |
| **Ledger Hashing** | Conjectured unpadded concatenated hash. | Audited real algorithm: Length-prefixed 5-part SHA-256 (`SENTINEL-EVIDENCE-LEDGER-V1`) with `canonicalJson`. | `sentinel-runtime/src/evidence.js` lines 411-420. |

---

## 3. Fase 1: Semántica de Identidad, Linaje y Causalidad (Kernel Tetragon v1.8.0)

### 3.1 Desacoplamiento de Dimensiones de Ejecución
El motor v5.1 estructura la telemetría del host en tres capas ortogonales:

```
┌────────────────────────────────────────────────────────────────────────┐
│ 1. PROCESS IDENTITY (¿Quién ejecuta?)                                  │
│    • host_id, boot_id, source_provider                                │
│    • host_pid (Process.pid de host_pid_ns)                             │
│    • exec_id (Tetragon execution ID)                                   │
│    • process_start_time                                                │
├────────────────────────────────────────────────────────────────────────┤
│ 2. PROCESS RELATIONSHIP & EXECUTION CONTEXT (¿Dónde y de quién viene?) │
│    • parent_exec_id, parent_host_pid, parent_start_time                │
│    • container_id, container_pid (Container.pid de container_ns)       │
│    • pid_namespace_id (Namespaces.pid.inum), is_host_pid_ns            │
│    • cgroup_id, tid                                                    │
├────────────────────────────────────────────────────────────────────────┤
│ 3. EVENT CAUSALITY (¿Una acción causó la otra?)                       │
│    • Dataflow proof (descriptor de archivo -> socket buffer)           │
│    • Byte transfer confirmation                                        │
│    • Temporal proximity dentro de la ventana de la regla               │
└────────────────────────────────────────────────────────────────────────┘
```

### 3.2 Taxonomía Corregida de Relaciones de Proceso

| Estado | Definición Formal | Implicación Genealógica | Implicación Causal |
|---|---|---|---|
| **`SAME_PROCESS`** | Mismo `host_id`, `boot_id`, `host_pid`, `exec_id` y `process_start_time`. | Identidad de ejecución coincidente. | Atribución al mismo actor. **Causalidad no demostrada sin prueba de flujo.** |
| **`VERIFIED_PARENT_CHILD`** | `child.parent_exec_id == parent.exec_id` y `child.parent_host_pid == parent.host_pid`. | Linaje genealógico directo demostrado. | Relación de parentesco. **Causalidad entre eventos específicos no demostrada.** |
| **`TEMPORAL_ASSOCIATION_ONLY`** | Proceso A y B dentro de `rule.correlation_window_ms`, sin coincidencia de `exec_id` ni enlace `parent_exec_id`. | Ninguna relación de identidad probada. | Coincidencia temporal pura. **Cero causalidad.** |
| **`PROCESS_IDENTITY_CONFLICT`** | Mismo `exec_id` reportado con diferentes `host_pid` en el mismo `boot_id` sin explicación de kernel. | Contradicción en telemetría o fixture. | **Causalidad rechazada formalmente.** |
| **`UNKNOWN`** | Telemetría incompleta (`host_pid` o `exec_id` ausentes). | Desconocida. | **Cero causalidad.** |

### 3.3 Métricas Forenses en el Expediente v5.1
Cuando se analiza un incidente, Cloud emite métricas desagregadas:

```json
"forensic_metrics": {
  "events_received": 3,
  "events_analyzed": 3,
  "candidate_temporal_patterns": 1,
  "identity_conflicts": 1,
  "same_process_attributions": 0,
  "verified_parent_child_links": 0,
  "causal_relations_validated": 0,
  "exfiltrations_confirmed": 0,
  "response_actions_executed": 0
}
```

---

## 4. Fase 2: ATT&CK y Renombrado Probatorio de Escenarios

### 4.1 Principio de Precisión en la Nomenclatura
Un expediente de ciberseguridad forense no puede emplear nombres de ataque concluyentes cuando el ataque es sólo una hipótesis investigativa.

- **SCENARIO_4**:
  - *Título Previo*: `SSH Private Key Reconnaissance & Tunneling`
  - *Título v5.1*: `Synthetic Scenario — Private Key Path Access and Outbound Port 2222 Connection Attempt`
- **SCENARIO_5**:
  - *Título Previo*: `Container Escape & Host /etc/shadow Exfiltration`
  - *Título v5.1*: `Synthetic Scenario — Host Shadow Path Access and Network Connection Attempt`

### 4.2 Calibración Estricta de Técnicas ATT&CK
- **`T1003.008` (OS Credential Dumping: /etc/shadow)**: `BEHAVIORAL_CANDIDATE · LOW`. Se observó acceso a la ruta `/etc/shadow`, sin prueba de lectura positiva ni extracción de hashes.
- **`T1611` (Escape to Host)**: `INVESTIGATION_HYPOTHESIS · LOW`. El acceso a `/proc/1/root` sugiere investigar límites de aislamiento, pero no demuestra ruptura de contenedor (puede ser contenedor privilegiado o con `hostPID=true`).
- **`T1005` (Data from Local System)**: `BEHAVIORAL_CANDIDATE · LOW`. Lectura de archivo sensible observada; recolección de bytes no demostrada.

---

## 5. Fase 3 & 4: Response & Mitigation Center

### 5.1 Máquina de Estados del Ciclo de Vida de Acciones (Action Lifecycle)

El ciclo de vida de cualquier medida de mitigación o respuesta en Sentinel Cloud comprende:

#### 7 Estados Primarios (Flujo Exitoso)
1. **`RECOMMENDED`**: El motor analítico propone una acción técnica basada en evidencia.
2. **`APPROVAL_PENDING`**: La acción requiere intervención humana o validación de política.
3. **`APPROVED`**: Un operador autorizado registró su consentimiento.
4. **`ACTION_REQUESTED`**: La orden se persistió y despachó al agente.
5. **`ACTION_ACCEPTED`**: El agente en el host validó sintaxis y política local.
6. **`ACTION_EXECUTED`**: El adaptador local invocó la primitiva del sistema operativo.
7. **`OUTCOME_VERIFIED`**: Evidencia independiente confirma el resultado deseado.

#### 7 Estados Alternativos y Terminales
- **`REJECTED`**: El analista rechazó explícitamente la recomendación.
- **`EXPIRED`**: La ventana de autorización expiró sin aprobación.
- **`TIMED_OUT`**: El agente no respondió dentro del límite de tiempo.
- **`FAILED`**: Error en la ejecución de la primitiva en el host.
- **`PARTIALLY_EXECUTED`**: La acción surtió efecto parcial (ej. 1 de 2 hilos suspendidos).
- **`OUTCOME_UNKNOWN`**: Se ejecutó la acción pero falta sensor para verificar el resultado.
- **`CANCELLED`**: Cancelada antes de la ejecución por cambio de condiciones.

### 5.2 Reglas de Integridad Operativa
1. **Persistencia Previa y Posterior**: La intención de la acción (`idempotency_key`, target, autorizador, timestamp) DEBE persistirse en base de datos ANTES de despachar la orden. El resultado se persiste DESPUÉS.
2. **`ACTION_ACCEPTED` $\neq$ Resultado**: Que el agente responda HTTP 200 o acepte la tarea NO demuestra que el proceso fue suspendido ni que la conexión fue bloqueada.
3. **`OUTCOME_VERIFIED` Exige Prueba Independiente**:
   - Suspensión de proceso requiere que un sondeo posterior de Tetragon/procfs demuestre estado `TASK_STOPPED` (`T`).
   - Bloqueo de red requiere verificar que la regla de filtro esté activa en kernel y que drops de paquetes se registren.
4. **Postura Actual**: En tanto `autoContain=false` y `dryRun=true`, el expediente muestra:
   `Status: NO_HOST_ACTION_EXECUTED · Observe-Only Policy Active`.

### 5.3 Fichas de Recomendación Corregidas

#### Ficha REC-01: Diagnóstico de Fixture Sintético e Identidad Histórica
- **Contexto Sintético**:
  - **Acción**: `VALIDATE_SYNTHETIC_FIXTURE_AND_NORMALIZATION`.
  - **Justificación**: Al tratarse de un entorno de benchmark, el analista debe revisar los generadores de eventos en lugar de inspeccionar PIDs volátiles en servidores reales.
- **Contexto Real de Producción**:
  - **Acción**: `INSPECT_HISTORICAL_PROCESS_RECORD`.
  - **Procedimiento**: Consultar registros históricos de `PROCESS_EXEC` y `PROCESS_EXIT` previamente preservados en el ledger para verificar cuándo se inició y terminó cada PID, evitando falsas atribuciones por reutilización de PIDs.

#### Ficha REC-02: Respuesta a Exposición de Clave Privada SSH
- **Objetivo**: Erradicar el riesgo de movimiento lateral sin interrumpir la disponibilidad del servicio.
- **Procedimiento de Mitigación**:
  1. Identificar sistemas y cuentas autorizadas que utilizan la clave `/home/deploy/.ssh/id_rsa`.
  2. Generar e instalar de inmediato un nuevo par de claves criptográficas.
  3. Verificar que los servicios de despliegue operen con la nueva clave.
  4. Revocar la clave pública previa en los archivos `authorized_keys` de todos los destinos.
- **Regla Estricta de Rollback**: **Queda terminantemente prohibido restaurar la clave privada sospechosa como mecanismo de rollback**. El rollback operativo consiste en restablecer configuraciones con credenciales nuevas validadas, nunca reintroduciendo material potencialmente filtrado.

---

## 6. Fase 5: Auditoría Real del Evidence Ledger (`src/evidence.js`)

### 6.1 Algoritmo Canónico de Hashing
La auditoría de `sentinel-runtime/src/evidence.js` revela que el ledger no utiliza concatenación simple ni estructuras Merkle, sino una **cadena hash secuencial con prefijos de longitud de 64 bits**:

$$\text{record\_hash}_i = \text{SHA-256}\Big(\text{len}(D) \parallel D \parallel \text{len}(S) \parallel S \parallel \text{len}(T) \parallel T \parallel \text{len}(P) \parallel P \parallel \text{len}(J) \parallel J\Big)$$

Donde:
- $\text{len}(x)$: Entero de 64 bits Big-Endian (`writeBigUInt64BE`) con la longitud en bytes de $x$.
- $D = \text{"SENTINEL-EVIDENCE-LEDGER-V1"}$ (Dominio criptográfico fijo).
- $S = \text{String}(sequence)$ (Número de secuencia 1-based, ej. `"1"`, `"2"`).
- $T = recordType$ (ej. `"event"`, `"incident"`, `"source_checkpoint"`).
- $P = previousHash$ (Hash del registro anterior o 64 ceros para génesis).
- $J = canonicalJson(payload)$ (JSON canónico determinista con claves ordenadas lexicográficamente y flotantes normalizados).

### 6.2 Integridad vs Completitud vs Anclaje
1. **Verificación de Integridad de Segmento**: Cloud puede verificar matemáticamente un segmento de 3 eventos recalculando los hashes $H_i$ si dispone de los payloads canónicos completos y el $H_{i-1}$.
2. **Completitud de Cadena**: La verificación de un segmento de 3 eventos **no demuestra** que no existieron eventos intermedios omitidos si la secuencia presenta saltos ($sequence_2 - sequence_1 > 1$).
3. **Anclaje Externo**: El ledger reporta explícitamente `external_anchor: false`. No existe timestamping externo de RFC 3161 ni firma TSA. Cloud debe reflejar esta limitación sin atribuir garantías de prueba inmutable absoluta.

---

## 7. Fase 6: Contexto del Negocio y Evaluación de Impacto

Para convertir el expediente de una simple traza de syscalls en un informe SOC profesional, v5.1 incorpora la sección **Business & Asset Context**:

```json
"business_context": {
  "asset_criticality": "TIER_2_STAGING_PIPELINE",
  "asset_owner": "secops-team@sentinel.dev",
  "environment": "STAGING",
  "workload_identity": "deploy-runner-worker",
  "confidentiality_impact": "POTENTIAL_CREDENTIAL_COMPROMISE_UNCONFIRMED",
  "integrity_impact": "NO_SYSTEM_MUTATION_OBSERVED",
  "availability_impact": "NO_SERVICE_DEGRADATION",
  "threat_intelligence_provenance": {
    "ip_classification": "RFC_5737_DOCUMENTATION_RESERVED",
    "external_lookups_performed": false,
    "provenance_note": "No external threat queries executed for documentation-range IP"
  }
}
```

---

## 8. Fase 7: Matriz de Pruebas de Aceptación (Tests Positivos y Negativos)

La suite de validación `analyze-incident.test.ts` de v5.1 debe implementar tanto validaciones de rechazo (negativas) como casos de éxito legítimo (positivos):

### Pruebas Negativas (Rechazo Determinista)
1. `NEG-01: PROCESS_IDENTITY_CONFLICT cuando PIDs difieren con el mismo exec_id`.
2. `NEG-02: Ruptura de linaje si parent_exec_id no coincide con parent.exec_id`.
3. `NEG-03: Desfase de PPID sin execve intermedio marcado como no atribuido`.
4. `NEG-04: Ausencia de namespaces inhabilita asunciones de container breakout`.
5. `NEG-05: Direcciones RFC 5737 clasificadas como SIMULATED_BENCHMARK_TARGET sin alerta de C2 real`.
6. `NEG-06: Prohibido marcar exfiltración cuando byte_count es 0 o no suministrado`.
7. `NEG-07: Prohibido marcar conexión establecida ante intento sin resultado de socket`.
8. `NEG-08: Emite NO_HOST_ACTION_EXECUTED cuando política es OBSERVE_ONLY`.
9. `NEG-09: Acción sin verificación de sensor marcada como OUTCOME_UNKNOWN`.
10. `NEG-10: Salud del sensor reportada pero no verificada en Cloud etiquetada como CLOUD_UNVERIFIED`.
11. `NEG-11: Sesgo de reloj > 500ms suspende cálculo de latencia de transporte`.

### Pruebas Positivas (Aceptación de Evidencia Válida)
1. `POS-01: Atribuye SAME_PROCESS cuando host_pid, exec_id, boot_id y start_time coinciden`.
2. `POS-02: Acepta container_pid distinto de host_pid cuando namespace_id es válido`.
3. `POS-03: Valida linaje VERIFIED_PARENT_CHILD cuando parent_exec_id enlaza unívocamente`.
4. `POS-04: Maneja reparenting de proceso sin generar falso conflicto de identidad`.
5. `POS-05: Acepta asociación temporal válida dentro de correlation_window_ms de la regla`.
6. `POS-06: Maneja terminación legítima de proceso y posterior reutilización de PID`.
7. `POS-07: Transición completa de ciclo de vida de acción desde RECOMMENDED hasta OUTCOME_VERIFIED`.
8. `POS-08: Fixture sintético genera recomendación de laboratorio, no comandos de host real`.

---

## 9. Declaración de Cumplimiento

Este documento representa la **especificación normativa definitiva** para la implementación de Sentinel Cloud Investigation Engine v5.1. No se han aplicado cambios al código ejecutable, ni en Sentinel Cloud ni en Sentinel Runtime, a la espera de la autorización para proceder.
