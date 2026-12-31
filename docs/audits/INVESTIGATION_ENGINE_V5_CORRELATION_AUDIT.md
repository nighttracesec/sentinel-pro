# SENTINEL CLOUD — INVESTIGATION ENGINE V5: CORRELATION INTEGRITY & INVESTIGATION VALIDATION AUDIT

**Audit Date**: November 9, 2026  
**Target Engine**: `runtime-evidence-analysis-v5`  
**Subject Expedients**: Synthetic Pentest Scenarios (SCENARIO_4: SSH Key Reconnaissance & SCENARIO_5: Container Escape / Host Shadow)  
**Status**: Formal Forensic Audit Complete — Local Validation Passed (16/16 Unit Tests Passed)  
**Constraints Enforced**: No modifications to Sentinel Runtime; no automated enforcement active (`observe-only`); no artificial data synthesis; no unauthorized deployments or git pushes.

---

## 1. Executive Summary & Audit Mandate

Following the deployment of `runtime-evidence-analysis-v4`, an adversarial forensic review identified critical epistemic vulnerabilities in how Sentinel Cloud correlated incoming telemetry. Most notably, the engine affirmed causal "SAME PROCESS" relationships between events whose operating system telemetry contained conflicting PIDs under the same execution identifier (`exec_id`), and misclassified RFC 5737 documentation IP addresses (`192.0.2.77`, `203.0.113.50`) as live external command-and-control (C2) servers.

Engine version `v5` was designed to transition Sentinel Cloud from an uncritical telemetry receptor into a deterministic forensic triage and correlation validation engine.

---

## 2. Veredicto por Criterio de Auditoría

| Fase | Criterio de Evaluación | Veredicto V4 (Previo) | Veredicto V5 (Auditado) | Justificación Técnica |
|---|---|---|---|---|
| **Fase 1 [P0]** | **Validación de Identidad de Proceso** | ❌ **FAIL** (Atribución Falsa) | ✅ **PASS** (Conflicto Formal) | Detecta `PROCESS_IDENTITY_CONFLICT` cuando un mismo `exec_id` aparece en PIDs distintos (PIDs 14200 vs 10420) sin transición de kernel documentada. |
| **Fase 2** | **Clasificación de Direcciones IP Especiales** | ❌ **FAIL** (Alarma Falsa) | ✅ **PASS** (RFC 5737 Conforme) | Separa `route_scope`, `address_classification` (`TEST-NET-1`, `TEST-NET-3`) y `malicious_attribution` (`SIMULATED_BENCHMARK_TARGET`). No etiqueta rangos de documentación como C2 externos. |
| **Fase 3** | **Calidad de Mapeo MITRE ATT&CK** | ⚠️ **PARTIAL** (Sobreafirmación) | ✅ **PASS** (Calibrado Estricto) | `T1611` degradado a `INVESTIGATION_HYPOTHESIS` (`LOW`). Cada técnica explicita evidencia requerida, evidencia observada y brechas probatorias. |
| **Fase 4** | **Consistencia Temporal y Sesgo de Reloj** | ⚠️ **PARTIAL** (Inconsistencia) | ✅ **PASS** (Orden Auditado) | Si el timestamp de origen supera la recepción en Cloud en >500 ms, se etiqueta `CLOCK_ORDER_INVALID` y se suspende el cálculo de latencia de transporte. |
| **Fase 5** | **Verificación Criptográfica y Semántica de Hashes** | ⚠️ **PARTIAL** (Ambigüedad) | ✅ **PASS** (Semántica Documentada) | Se documenta formalmente que `source_event_key == record_hash` es un artefacto de encapsulación 1:1 en laboratorio sintético, no dos garantías independientes. |
| **Fase 6** | **Desacople de Observabilidad** | ⚠️ **PARTIAL** (Equívoco) | ✅ **PASS** (Matizado Riguroso) | Se separa `runtime_reported_state: HEALTHY` de `cloud_independent_verification: NOT_VERIFIED` y `event_loss_counters: NOT_SUPPLIED`. |
| **Fase 7** | **Calidad del Reporte e Integridad de Contención** | ⚠️ **PARTIAL** (Sobreafirmación) | ✅ **PASS** (Política vs Acción) | `OBSERVE_ONLY` se reclasifica como `POLICY_MODE_OBSERVE_ONLY`. No se presenta como una acción de contención ejecutada en el host. |
| **Fase 8** | **Consistencia de Tablero y Filtros** | ⚠️ **PARTIAL** (Filtro Flash (0)) | ✅ **PASS** (Estado Asíncrono) | Manejo de estados de carga asíncrona (`loading ? '…' : length`) para evitar conteos falsos en cero en la interfaz. |

---

## 3. Casos de Identidad Rechazados y Análisis de Integridad (Fase 1 - P0)

### Caso A: Escenario 5 (`container_agent`)
* **Evento 1 (`PROCESS_EXEC`)**: PID 14200, PPID 14100, `exec_id: exec_agent_200`, binario: `/usr/local/bin/container_agent`
* **Evento 2 (`FILE_READ`)**: PID 14200, PPID 10400, `exec_id: exec_agent_200`, path: `/proc/1/root/etc/shadow`
* **Evento 3 (`NETWORK_CONNECT`)**: PID 10420, PPID 10400, `exec_id: exec_agent_200`, target: `192.0.2.77:4444`

#### Dictamen Forense
* **Análisis V4**: Afirmaba `SAME_PROCESS` entre Evento 2 y Evento 3 basándose únicamente en la coincidencia del string `exec_id: exec_agent_200`.
* **Corrección V5**: En la arquitectura del kernel Linux, una instancia de ejecución (`task_struct`) retiene un único PID inmutable durante toda su vida operativa. Dos eventos en el mismo arranque que reportan PIDs distintos (PID 14200 vs PID 10420) pero el mismo `exec_id` representan un **conflicto de identidad irresoluble** (`PROCESS_IDENTITY_CONFLICT`).
* **Veredicto Emitido**:
  * `attribution_scope: PROCESS_IDENTITY_CONFLICT`
  * `basis: CONFLICTING_PIDS_SHARING_SAME_EXEC_ID`
  * `assessment: TEMPORAL_SEQUENCE_WITH_IDENTITY_CONFLICT`
  * Se rechaza la atribución de una secuencia causal unificada a un único proceso.

### Caso B: Escenario 4 (`deploy_worker`)
* **Evento 1 (`PROCESS_EXEC`)**: PID 13400, PPID 13350, `exec_id: exec_worker_400`, binario: `/usr/bin/deploy_worker`
* **Evento 2 (`FILE_READ`)**: PID 13400, PPID 10400, `exec_id: exec_worker_400`, path: `/home/deploy/.ssh/id_rsa`
* **Evento 3 (`NETWORK_CONNECT`)**: PID 10420, PPID 10400, `exec_id: exec_worker_400`, target: `203.0.113.50:2222`

#### Dictamen Forense
* **Análisis V4**: Afirmaba una secuencia causal completa de exfiltración dentro del mismo proceso.
* **Corrección V5**: Mismo patrón defectuoso. PID 13400 y PID 10420 no pueden coexistir bajo el mismo identificador de ejecución. No existe registro de `parent_exec_id` que demuestre que PID 10420 desciende de PID 13400.
* **Veredicto Emitido**: `PROCESS_IDENTITY_CONFLICT`.

---

## 4. Correlaciones Válidas vs Correlaciones No Demostradas

### Correlaciones Válidas (Aceptadas por V5)
1. **Linaje Directo Demostrado (`DIRECT_PARENT_CHILD`)**:
   * Requiere que el `parent_exec_id` del proceso hijo coincida de forma unívoca con el `exec_id` del proceso padre en el mismo `host_id` y `boot_id`.
   * En ausencia de conflicto de PID, valida la causalidad inter-proceso con precisión determinista.
2. **Instancia de Proceso Única (`SAME_PROCESS`)**:
   * Requiere concordancia estricta de `host_id`, `boot_id`, `pid` y `exec_id`.
   * Registra advertencia si el `ppid` cambia sin mediar un evento `execve` intermedio.

### Correlaciones No Demostradas (Rechazadas o Degradas por V5)
1. **Asociación Temporal Huérfana (`TEMPORAL_ASSOCIATION_ONLY`)**:
   * Dos eventos cercanos en tiempo (<60 s) en el mismo host pero con PIDs diferentes y sin `parent_exec_id` demostrable.
   * Se etiqueta explícitamente: *"Coincidencia temporal entre procesos independientes; no demuestra relación causal ni transferencia de datos."*
2. **Conflicto de Identidad (`PROCESS_IDENTITY_CONFLICT`)**:
   * Prohibición absoluta de atribuir exfiltración o compromiso cuando los metadatos de identidad se contradicen.

---

## 5. Taxonomía de Red y Clasificación Normativa (Fase 2)

El motor V5 implementó el módulo de clasificación normativa estricta basado en RFC 5737 y RFC 6890:

```typescript
export interface DestinationClassification {
  scope: 'LOOPBACK' | 'PRIVATE_OR_LINK_LOCAL' | 'DOCUMENTATION_BENCHMARK' | 'PUBLIC_ROUTABLE' | 'HOSTNAME_UNRESOLVED' | 'NOT_SUPPLIED';
  address_classification: string;
  rfc_reference: string | null;
  threat_intelligence_status: 'NOT_QUERIED';
  malicious_attribution: 'UNCONFIRMED' | 'SIMULATED_BENCHMARK_TARGET' | 'NOT_APPLICABLE';
}
```

### Resultados de Clasificación Aplicados
* `192.0.2.77:4444`:
  * Scope: `DOCUMENTATION_BENCHMARK`
  * Clasificación: `TEST-NET-1_DOCUMENTATION_BENCHMARK`
  * Norma: `RFC 5737 Section 3`
  * Atribución Maliciosa: `SIMULATED_BENCHMARK_TARGET`
* `203.0.113.50:2222`:
  * Scope: `DOCUMENTATION_BENCHMARK`
  * Clasificación: `TEST-NET-3_DOCUMENTATION_BENCHMARK`
  * Norma: `RFC 5737 Section 3`
  * Atribución Maliciosa: `SIMULATED_BENCHMARK_TARGET`
* `127.0.0.1:18080`:
  * Scope: `LOOPBACK`
  * Clasificación: `LOOPBACK_IPV4`
  * Norma: `RFC 1122 Section 3.2.1.3`
  * Atribución Maliciosa: `NOT_APPLICABLE`

---

## 6. Mapeo de Técnicas ATT&CK y Exigencia Probatoria (Fase 3)

Toda técnica candidato en V5 incluye ahora una declaración estructurada de cuatro cuadrantes:

### T1611: Escape to Host
* **Status**: `INVESTIGATION_HYPOTHESIS` (Degradado desde candidato directo).
* **Confianza**: `LOW`.
* **Evidencia Requerida**: Aislamiento de namespaces de contenedor (`pid_ns`, `mnt_ns`, `net_ns`), configuración de cgroups y demostración de ejecución o modificación en el filesystem del host.
* **Evidencia Observada**: Travesía de path `/proc/1/root/etc/shadow`.
* **Brecha / Contradicción**: No se suministraron identificadores de namespace ni pruebas de escape efectivo. La cadena de texto por sí sola no constituye evidencia de ruptura de contenedor.

### T1003.008: OS Credential Dumping (/etc/shadow)
* **Status**: `BEHAVIORAL_CANDIDATE`.
* **Confianza**: `LOW`.
* **Evidencia Requerida**: Extracción efectiva de hashes de contraseñas.
* **Evidencia Observada**: Operación de lectura/apertura en `/etc/shadow`.
* **Brecha**: No se capturaron bytes leídos ni contenido; el volcado de credenciales no está demostrado.

### T1552.004: Unsecured Credentials (Private Keys)
* **Status**: `BEHAVIORAL_CANDIDATE`.
* **Confianza**: `LOW`.
* **Evidencia Requerida**: Recolección de claves privadas utilizables.
* **Evidencia Observada**: Acceso al archivo `.ssh/id_rsa`.
* **Brecha**: Contenido de la clave y posterior uso en autenticación no verificados.

### Técnicas Retenidas Formalmente (`mappings_withheld`)
* `T1041 (Exfiltration Over C2)`: Retenida. No se infiere de intentos de conexión sin prueba de transferencia y relación C2 confirmada.
* `T1567 (Exfiltration Over Web Service)`: Retenida. No se infiere sin confirmación de servicio web remoto y recepción probada.

---

## 7. Pruebas Nuevas y Resultados de Verificación Local

La batería de pruebas unitarias en `src/lib/runtime/analyze-incident.test.ts` fue ampliada con 8 nuevas verificaciones normativas:

```bash
> vitest run src/lib/runtime/analyze-incident.test.ts

 ✓ src/lib/runtime/analyze-incident.test.ts (16 tests) 72ms
   ✓ separates agent-reported facts from conclusions and limitations
   ✓ does not claim remote receipt for a positive local send result
   ✓ bounds generated analysis for oversized event lists and attacker-controlled strings
   ✓ analyzes a same-process sensitive-path attempt followed by loopback connect without claiming exfiltration
   ✓ correlates sensitive-file activity in an exited child to its direct parent network attempt
   ✓ does not attribute a file and network sequence to an unrelated process or a different boot
   ✓ does not dress an unattached Runtime claim as an evidence analysis
   ✓ shows a process-rate incident as one reported execution without asserting malicious activity
   ✓ maps MITRE ATT&CK techniques for SSH key theft and network connect
   ✓ maps MITRE ATT&CK techniques for container escape to host shadow
   ✓ maps MITRE ATT&CK technique T1548 for capability check
   ✓ maps MITRE ATT&CK techniques T1059 and T1071 for reverse shell sequence
   ✓ detects PROCESS_IDENTITY_CONFLICT when events share exec_id but report conflicting PIDs (Case A: container_agent)
   ✓ detects PROCESS_IDENTITY_CONFLICT for Case B (deploy_worker) with TEST-NET-3 classification
   ✓ retains T1611 as an INVESTIGATION_HYPOTHESIS with LOW confidence without namespace proof
   ✓ identifies CLOCK_ORDER_INVALID when source timestamp is ahead of Cloud receipt

Test Files  1 passed (1)
Tests       16 passed (16)
Duration    2.14s
```

---

## 8. Limitaciones Pendientes y Condiciones de Operación

1. **Aislamiento de Telemetría**: El motor de Sentinel Cloud evalúa fielmente los recibos provistos por el agente. Si el agente emite identidades de proceso defectuosas (como ocurrió en los arneses de los escenarios sintéticos), el motor Cloud emite formalmente un veredicto de conflicto de identidad y suspende conclusiones de causalidad.
2. **Anclaje TSA RFC 3161**: Los hashes reportados en el libro mayor continúan dependiendo de la custodia del agente en host; Cloud no ejecuta firma de tiempo externa independiente por el momento.
3. **Restricción de Despliegue**: En cumplimiento estricto del mandato de auditoría, las modificaciones de la Fase V5 residen verificadas en el entorno de pruebas local de `sentinel-cloud` y no han sido sometidas a git commit, git push ni despliegue en producción hasta instrucción explícita del operador.
