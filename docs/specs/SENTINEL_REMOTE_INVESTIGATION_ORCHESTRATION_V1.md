# SENTINEL CLOUD — REMOTE INVESTIGATION & RESPONSE ORCHESTRATION ARCHITECTURE SPECIFICATION V1
## A Governed, Capability-Based SOAR Architecture for Cloud-to-Runtime Investigation

**Document Reference**: `docs/specs/SENTINEL_REMOTE_INVESTIGATION_ORCHESTRATION_V1.md`  
**Revision**: 1.0  
**Date**: November 10, 2026  
**Status**: Formal Architectural Specification — Pending Approval Prior to Implementation  
**Classification**: Enterprise Security Operations & Architecture  
**Strict Operational Constraints**: No modifications to runtime code; no enforcement enabled (`dryRun=true`, `autoContain=false`); no host commands executed; no commits, deploys, or git pushes prior to explicit operator sign-off.

---

## 1. Executive Summary & Problem Statement

### 1.1 The Classical Limitation
In conventional security telemetry architectures, the flow of information is strictly unidirectional and passive:
$$\text{Sensor (Agent)} \xrightarrow{\quad\text{Telemetry}\quad} \text{Cloud Backend} \xrightarrow{\quad\text{Dashboard}\quad} \text{Human Analyst}$$

When Sentinel Cloud receives an incident—such as `SUSPICIOUS_EXFILTRATION_SEQUENCE`—its deterministic correlation engine often identifies **missing forensic context** (e.g., conflicting PIDs sharing an `exec_id`, unverified container isolation boundaries, or unconfirmed network connection results). Under the passive model, Cloud cannot resolve these ambiguities; it can only present an unresolved report.

### 1.2 The Dangerous Anti-Pattern: The Unrestricted Remote Shell
A common industry mistake is providing an arbitrary remote shell (`ssh` daemon, reverse bash session, or `exec_command` API) where Cloud or an LLM writes shell strings that execute as `root`. This anti-pattern introduces severe security vulnerabilities:
1. **Catastrophic Blast Radius**: A compromise of Cloud, an administrative tenant token, or an AI prompt injection translates into instantaneous, unconstrained host compromise across the entire customer fleet.
2. **Inversion of Perimeter Control**: Requiring inbound firewall ports or listening sockets violates zero-trust enterprise boundaries.
3. **Absence of Provenance & Forensic Custody**: Ad-hoc commands produce unstructured, non-reproducible stdout text rather than verifiable, immutable evidence.

### 1.3 The Governed Solution: Structured Capability Orchestration
Sentinel introduces a **Governed Investigation & Response Loop** inspired by NIST SP 800-61 Rev. 3, Cisco XDR, and IBM QRadar SOAR principles. Cloud never executes arbitrary shell commands. Instead, Cloud dispatches **typed, schema-validated Diagnostic Tasks** selected from a strictly controlled **Capability Registry**. 

All communication is conducted over the **pre-existing outbound authenticated telemetry channel** initiated by Runtime. The agent's local security policy possesses absolute veto authority: **DENY always overrides ALLOW**, and Cloud can never escalate its own permissions.

```
┌────────────────────────────────────────────────────────────────────────┐
│ SENTINEL GOVERNED INVESTIGATION & RESPONSE LOOP                        │
├────────────────────────────────────────────────────────────────────────┤
│ 1. Sentinel Runtime (Host)                                             │
│    • Kernel eBPF sensor observes events & commits to local ledger.     │
│    • Dispatches initial incident envelope over outbound TLS.           │
│                                                                        │
│ 2. Sentinel Cloud Investigation Engine                                 │
│    • Analyzes envelope, flags anomalies (e.g. PID identity conflict).  │
│    • Evaluates playbooks to identify precise missing facts.            │
│                                                                        │
│ 3. Authorization & Permission Gate                                     │
│    • Validates customer policy: Level 0 (None), Level 1 (Auto Read),   │
│      Level 2 (Human Approval Required), Level 3 (Response Locked).     │
│                                                                        │
│ 4. Outbound Polling & Task Delivery                                    │
│    • Runtime polls Cloud or receives task via existing duplex channel. │
│    • Verifies nonce, timestamp, signature, and local capability policy.│
│                                                                        │
│ 5. Runtime Diagnostic Executor                                         │
│    • Executes typed OS/procfs/ledger read adapter (Read-Only).         │
│    • Redacts credentials, caps output, and cryptographically signs.    │
│                                                                        │
│ 6. Cloud Evidence Ingestion & Reanalysis                              │
│    • Ingests structured result, links it to incident dossier.          │
│    • Re-evaluates hypothesis: CONFLICT RESOLVED / UNRESOLVED.          │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Fase 1: Arquitectura Global del Sistema

```mermaid
flowchart TD
    subgraph Host["Customer Monitored Node (Linux / WSL2)"]
        Sensor["Tetragon eBPF Sensor"] -->|Ring Buffer| Daemon["Sentinel Runtime Daemon"]
        Ledger[("Evidence Ledger (SQLite)")] <-->|Chain Hashing| Daemon
        Executor["Runtime Task Executor"] <-->|Local OS Adapters| Daemon
        PolicyEngine["Local Policy Engine (DENY Priority)"] -->|Enforces| Executor
    end

    subgraph Transport["Secure Transport (Outbound Only)"]
        Daemon -->|mTLS / Bearer snt_rt_*| IngestAPI["Cloud Ingest API (Reverse Polling)"]
    end

    subgraph Cloud["Sentinel Cloud Platform"]
        IngestAPI --> DB[("Supabase Incident & Evidence Store")]
        DB --> Engine["Investigation Engine v5.1"]
        Engine --> PlaybookOrch["Playbook Orchestrator"]
        PlaybookOrch --> TaskSched["Task Scheduler & Queue"]
        TaskSched --> ApprovalSvc["Human Approval Service"]
        ApprovalSvc --> IngestAPI
        DB --> Reanalysis["Reanalysis Engine"]
        Reanalysis --> UI["Security Operations Console"]
    end
```

### Componentes de la Arquitectura
1. **Cloud Investigation Engine**: Motor determinista que evalúa los incidentes recibidos, genera candidatos ATT&CK y detecta vacíos de evidencia.
2. **Playbook Orchestrator**: Selecciona y secuencia tareas de diagnóstico específicas para el tipo de incidente.
3. **Task Scheduler & Queue**: Encola tareas de investigación pendientes, gestiona tiempos de expiración y garantiza idempotencia.
4. **Approval Service**: Gestiona el flujo de trabajo de aprobación humana para tareas que exceden la autonomía configurada.
5. **Runtime Capability Registry**: Catálogo canónico de operaciones permitidas, inmutable y tipado.
6. **Runtime Task Executor**: Módulo local en el agente que ejecuta exclusivamente adaptadores de solo lectura autorizados.
7. **Structured Result Ingestion**: Valida que la respuesta del agente cumpla el esquema estricto y la adjunta al dossier.
8. **Reanalysis Engine**: Vuelve a ejecutar la correlación incorporando la nueva evidencia diagnóstica.

---

## 3. Fase 2: Registro Canónico de Capacidades (Diagnostic Capability Registry)

Queda estrictamente prohibida la ejecución de comandos shell arbitrarios. El ejecutor local de Sentinel Runtime solo acepta operaciones registradas en el catálogo oficial:

| Dominio | Identificador de Capacidad | Nivel de Riesgo | Descripción Operativa | Fuentes del Sistema / Adaptador |
|---|---|---|---|---|
| **HOST** | `host.baseline` | BAJO | Obtiene arquitectura, versión de kernel, boot ID, uptime y hostname. | `/proc/sys/kernel/{osrelease,version}`, `/proc/sys/kernel/random/boot_id` |
| **HOST** | `host.health` | BAJO | Estado del sensor eBPF, pérdida de eventos en buffer y espacio en disco. | Tetragon health status, `/proc/sys/fs/epoll`, filesystem stats |
| **HOST** | `host.clock_status` | BAJO | Sincronización NTP, deriva del reloj monotonic y offset UTC. | `adjtimex(2)`, `/proc/uptime`, `/proc/timer_list` |
| **PROCESS** | `process.identity_snapshot` | BAJO | Snapshot puntual de UID, EUID, start_time, namespaces y path ejecutable. | `/proc/[pid]/{status,stat,cmdline,ns/*}` |
| **PROCESS** | `process.lineage_snapshot` | BAJO | Árbol genealógico inmediato (padre, abuelo, subreaper) de un proceso. | `/proc/[pid]/status` (`PPid`), `/proc/[ppid]/status` |
| **PROCESS** | `process.history_lookup` | MEDIO | Búsqueda en el ledger local de eventos previos `PROCESS_EXEC` y `PROCESS_EXIT`. | Consulta SQL determinista sobre `evidence_records` |
| **NETWORK** | `network.socket_snapshot` | MEDIO | Lista de sockets TCP/UDP activos, puertos locales/remotos y PIDs asociados. | `/proc/net/{tcp,tcp6,udp}`, `/proc/[pid]/fd/*` (socket inodes) |
| **NETWORK** | `network.route_snapshot` | MEDIO | Tabla de enrutamiento del host y namespaces de red activos. | `/proc/net/route`, `ip route` adapter |
| **NETWORK** | `network.connect_result_lookup`| MEDIO | Resultado del handshake TCP capturado por eBPF para un par IP:puerto. | Búsqueda en el ledger local de eventos `NETWORK_CONNECT_RESULT` |
| **FILE** | `file.metadata_snapshot` | BAJO | Inodo, permisos (octal), UID propietario, GID y tamaño en bytes. | `stat(2)` syscall directa sobre ruta normalizada |
| **FILE** | `file.access_history` | MEDIO | Eventos históricos de `FILE_READ` o `FILE_OPEN` sobre una ruta sensible. | Consulta SQL sobre `evidence_records` |
| **CONTAINER** | `container.context_snapshot` | MEDIO | Identificador de contenedor, driver de cgroup y montajes de aislamiento. | `/proc/[pid]/cgroup`, `/proc/[pid]/mountinfo` |
| **CONTAINER** | `container.namespace_snapshot`| MEDIO | Inodos de namespaces (`ipc`, `mnt`, `net`, `pid`, `user`, `uts`) frente a host. | `/proc/[pid]/ns/*` comparados con `/proc/1/ns/*` |
| **EVIDENCE** | `ledger.verify_segment` | MEDIO | Verificación matemática local de la cadena de hashes para un rango de secuencia. | `EvidenceLedger.verifyIntegrity()` local |
| **EVIDENCE** | `ledger.export_segment` | MEDIO | Exportación de registros canónicos originales para re-verificación en Cloud. | Extracción de registros de `evidence_records` |
| **LOGS** | `logs.filtered_query` | MEDIO | Consulta delimitada de logs de sistema (journald/syslog) para un servicio. | `sd-journal` API con ventana temporal máxima de 5 minutos |

### 3.1 Contrato Formal de Capacidad: Ejemplo `process.identity_snapshot`
```json
{
  "capability_id": "process.identity_snapshot",
  "version": "1.0.0",
  "access_mode": "READ_ONLY",
  "risk_level": "LOW",
  "timeout_ms": 3000,
  "max_output_bytes": 16384,
  "parameter_schema": {
    "type": "object",
    "required": ["pid", "expected_boot_id"],
    "properties": {
      "pid": { "type": "integer", "minimum": 1, "maximum": 4194304 },
      "expected_boot_id": { "type": "string", "pattern": "^[a-f0-9\\-]+$" },
      "expected_process_start_time": { "type": "string", "format": "date-time" }
    },
    "additionalProperties": false
  },
  "forbidden_data": [
    "environment_variables",
    "memory_dump",
    "raw_stack_memory",
    "unredacted_sensitive_arguments"
  ],
  "redaction_policy": {
    "mask_patterns": [
      "(?i)(password|passwd|secret|token|api_key|auth)=[^\\s&]+"
    ]
  }
}
```

---

## 4. Fase 3: Control de Permisos y Política del Cliente (Customer Permission Control)

### 4.1 Niveles de Autonomía de Investigación
El cliente selecciona la política operativa en `Administration → Investigation & Response Policies`:

```
┌────────────────────────────────────────────────────────────────────────┐
│ Nivel 0: Cloud Analysis Only                                           │
│ • Riesgo: Nulo.                                                        │
│ • Cloud analiza únicamente la telemetría ya recibida.                  │
│ • Cero solicitudes enviadas al host.                                   │
├────────────────────────────────────────────────────────────────────────┤
│ Nivel 1: Automatic Read-Only Diagnostics (Recomendado)                 │
│ • Riesgo: Muy bajo.                                                    │
│ • Runtime responde automáticamente a consultas de metadatos tipadas.   │
│ • Limitado a capacidades marcadas como LOW risk.                       │
├────────────────────────────────────────────────────────────────────────┤
│ Nivel 2: Analyst Human Approval Required                               │
│ • Riesgo: Bajo / Controlado.                                           │
│ • Cloud propone tareas de diagnóstico (LOW y MEDIUM risk).             │
│ • Un analista humano autorizado debe pulsar "Aprobar Tarea".           │
├────────────────────────────────────────────────────────────────────────┤
│ Nivel 3: Controlled Response Actions (Bloqueado / Fase Futura)         │
│ • Riesgo: Alto.                                                        │
│ • Acciones que modifican el entorno (suspensión, aislamiento).         │
│ • Estrictamente deshabilitado en v1 (`autoContain=false`).             │
└────────────────────────────────────────────────────────────────────────┘
```

### 4.2 Reglas Inviolables de Gobernanza
1. **Prioridad Absoluta de DENY**: Si una política de nivel de organización o de grupo prohíbe una capacidad, ninguna configuración de host individual o regla permisiva de Cloud puede anular esa prohibición.
2. **Imposibilidad de Auto-Elevación de Cloud**: Las políticas locales de Runtime se cargan desde el archivo local protegido en el host (`/etc/sentinel/agent.conf` o `policy.json`). Cloud puede solicitar una tarea, pero el agente la rechazará localmente si no está explícitamente permitida en su configuración del host.
3. **Segmentación por Entorno**: Las políticas de `production` están aisladas de `staging`. Un servidor de producción nunca heredará permisos de laboratorio.

---

## 5. Fase 4: Protocolo Seguro de Mensajería de Tareas (Task Protocol)

### 5.1 Estructura del Despacho de Tarea (`InvestigationTaskRequest`)
```json
{
  "task_id": "tsk_8f9a2b1c_1794132000",
  "tenant_id": "org_enterprise_alpha",
  "agent_id": "host_prod_k8s_node_01",
  "incident_id": "inc_scenario_5_1794131950",
  "playbook_id": "pbk_process_identity_conflict_v1",
  "capability_id": "process.identity_snapshot",
  "capability_version": "1.0.0",
  "parameters": {
    "pid": 10420,
    "expected_boot_id": "boot_wsl2_01"
  },
  "security_context": {
    "policy_version": "2026.11.01",
    "approval_id": "appr_usr_analyst_042",
    "approved_by": "analyst@sentinel.dev",
    "approved_at": "2026-11-10T12:30:00Z",
    "nonce": "a7b3c9d1e5f24830a1b2c3d4e5f60718",
    "idempotency_key": "idemp_tsk_8f9a2b1c_attempt_1",
    "issued_at": "2026-11-10T12:30:01Z",
    "expires_at": "2026-11-10T12:35:01Z",
    "timeout_ms": 3000,
    "max_output_bytes": 16384
  }
}
```

### 5.2 Controles de Seguridad en el Agente
Al recibir una tarea, el agente local valida:
1. **Autenticación del Servidor**: Canal mTLS o firma válida de la clave pública del servidor Cloud.
2. **Destinatario Unívoco**: `agent_id == local_host_id`.
3. **No-Caducidad**: `now() <= expires_at`.
4. **Anti-Replay**: El `nonce` no ha sido procesado en las últimas 24 horas (almacenado en cache local LRU).
5. **Idempotencia**: Si la tarea con esa `idempotency_key` ya fue ejecutada, devuelve el resultado cacheado sin re-ejecutar.
6. **Política Local**: `capability_id` está autorizada en la política local del host.
7. **Validación de Parámetros**: Parámetros validados contra el esquema JSON de la capacidad.

---

## 6. Fase 5: Ciclo de Vida de Tareas de Investigación

```mermaid
stateDiagram-v2
    [*] --> TASK_PROPOSED: Cloud identifies missing fact
    TASK_PROPOSED --> APPROVAL_PENDING: Requires human approval (Level 2)
    TASK_PROPOSED --> APPROVED: Auto-approved (Level 1)
    APPROVAL_PENDING --> APPROVED: Analyst confirms
    APPROVAL_PENDING --> DENIED: Analyst rejects
    APPROVAL_PENDING --> EXPIRED: Window elapsed

    APPROVED --> TASK_DISPATCHED: Cloud queues task for agent
    TASK_DISPATCHED --> TASK_ACCEPTED: Agent validates locally
    TASK_DISPATCHED --> TIMED_OUT: Agent unreachable

    TASK_ACCEPTED --> TASK_RUNNING: Agent starts read adapter
    TASK_RUNNING --> RESULT_RETURNED: Execution complete
    TASK_RUNNING --> FAILED: Local execution error
    TASK_RUNNING --> PARTIAL_RESULT: Byte limit or timeout reached

    RESULT_RETURNED --> RESULT_VALIDATED: Cloud verifies schema & signature
    RESULT_VALIDATED --> ARCHIVED: Integrated into Case Dossier
```

### Separación Estricta de Ciclos de Vida
- **Ciclo de Tareas de Investigación** (`TASK_*`): Mide la adquisición de información diagnóstica pasiva.
- **Ciclo de Acciones de Respuesta** (`ACTION_*`): Mide la contención activa y mutación del entorno.
- Una tarea completada con éxito (`RESULT_VALIDATED`) **no significa que el incidente esté cerrado ni que el ataque haya sido contenido**.

---

## 7. Fase 6: Contrato del Resultado Diagnóstico (`StructuredDiagnosticResult`)

```json
{
  "task_id": "tsk_8f9a2b1c_1794132000",
  "agent_id": "host_prod_k8s_node_01",
  "capability_id": "process.identity_snapshot",
  "capability_version": "1.0.0",
  "execution_metadata": {
    "started_at": "2026-11-10T12:30:02.100Z",
    "completed_at": "2026-11-10T12:30:02.145Z",
    "duration_ms": 45,
    "execution_status": "SUCCESS",
    "exit_code": 0,
    "clock_quality": "SYNCHRONIZED_NTP",
    "output_bytes": 1024
  },
  "provenance": {
    "source_provider": "procfs_direct_reader",
    "adapter_version": "1.8.0-procfs-r1",
    "kernel_version": "6.6.36.6-microsoft-standard-WSL2",
    "agent_reported_integrity": "UNMODIFIED"
  },
  "result_payload": {
    "pid": 10420,
    "exists": true,
    "process_status": "RUNNING",
    "uid": 1000,
    "euid": 1000,
    "ppid": 10400,
    "executable_path": "/usr/bin/curl",
    "process_start_time": "2026-11-10T12:28:10.000Z",
    "namespaces": {
      "pid_ns_inum": 4026531836,
      "is_host_pid_ns": true,
      "net_ns_inum": 4026531992,
      "is_host_net_ns": true
    },
    "cgroup_path": "/user.slice/user-1000.slice/session-1.scope"
  },
  "redaction_summary": {
    "applied": true,
    "masked_field_count": 0
  },
  "result_digest": "4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a"
}
```

---

## 8. Fase 7: Playbooks de Investigación Diagnóstica

### Playbook 1: Conflicto de Identidad de Proceso (`pbk_process_identity_conflict_v1`)
- **Pregunta Investigativa**: ¿Por qué dos eventos comparten el mismo `exec_id` con PIDs diferentes? ¿Hubo fork/clone sin nuevo execve, o es un artefacto de prueba sintética?
- **Evidencia Existente**: Evento A (`pid: 14200`, `exec_id: exec_agent_200`), Evento B (`pid: 10420`, `exec_id: exec_agent_200`).
- **Capacidades Solicitadas**:
  1. `process.identity_snapshot` para PID 14200 y PID 10420.
  2. `process.history_lookup` para buscar eventos de creación de proceso asociados a ese `exec_id`.
  3. `container.namespace_snapshot` para verificar si uno de los PIDs pertenece a un namespace de contenedor.
- **Ramas de Decisión Tras el Resultado**:
  - *Rama A (Mismo host PID ns, PIDs distintos, sin linaje)*: **CONFIRMED_TELEMETRY_OR_FIXTURE_DEFECT**. Mantener `PROCESS_IDENTITY_CONFLICT`, degradar severidad a `INFORMATIONAL/TEST`.
  - *Rama B (PID 14200 es host_pid, PID 10420 es container_pid con mismo inodo de namespace)*: **NAMESPACE_MAPPING_RESOLVED**. Identidad unificada demostrada; continuar evaluación causal.
  - *Rama C (PIDs reciclados en instantes temporales distintos)*: **PID_REUSE_DETECTED**. Rechazar correlación temporal.

### Playbook 2: Acceso a Clave Privada SSH (`pbk_ssh_private_key_access_v1`)
- **Pregunta Investigativa**: ¿La clave privada leída fue transferida o utilizada en la conexión saliente observada?
- **Evidencia Existente**: `FILE_READ` sobre `/home/deploy/.ssh/id_rsa`, `NETWORK_CONNECT` hacia `203.0.113.50:2222`.
- **Capacidades Solicitadas**:
  1. `file.metadata_snapshot` sobre `/home/deploy/.ssh/id_rsa` (permisos, propietario, tamaño).
  2. `network.socket_snapshot` para identificar el proceso dueño del socket en puerto 2222.
  3. `host.baseline` para clasificar si el host es un runner de CI/CD con SSH autorizado.
- **Ramas de Decisión**:
  - *Rama A (Destino en rango RFC 5737)*: **SIMULATED_BENCHMARK_TARGET**. Clasificar como prueba de laboratorio; suspender enriquecimiento externo.
  - *Rama B (Socket pertenece a binario legítimo `ssh` o `git`)*: **AUTHORIZED_PIPELINE_ACTIVITY**. Calificar como bajo riesgo operativo.
  - *Rama C (Socket pertenece a intérprete interactivo o shell)*: **SUSPICIOUS_UNAUTHORIZED_TUNNEL**. Proponer revocación preventiva de clave pública al analista humano.

---

## 9. Fase 8: Barreras de Seguridad y Operaciones Prohibidas (Safety & Guardrails)

Para la Versión 1 de esta arquitectura, quedan **terminantemente excluidas y bloqueadas en código**:
1. **Prohibición de Shell Arbitrario**: Ninguna interfaz de usuario ni endpoint API aceptará cadenas de texto para pasar a `/bin/sh` o `execve`.
2. **Prohibición de Extracción de Archivos Confidenciales**: Ninguna capacidad recopilará el contenido interno de `/etc/shadow`, claves privadas `.pem`/`id_rsa`, certificados SSL privados, ni archivos `.env`. Las capacidades de archivo son estrictamente de **metadatos** (`stat`, permisos, tamaño, inodo).
3. **Prohibición de Volcados de Memoria**: Sin dumps de memoria de proceso ni de kernel.
4. **Prohibición de Enriquecimiento Externo contra Redes Privadas**: Ninguna IP clasificada en RFC 1918, RFC 5737 o RFC 6598 será enviada a APIs de Threat Intelligence públicas (AbuseIPDB, Shodan).
5. **Bloqueo de Modificación en Host**: No se ejecutarán suspensiones de proceso, matanza (`kill`), aislamiento de red ni cambios de iptables.

---

## 10. Fase 9: Especificación de la Interfaz de Usuario (UI / Dossier)

### 10.1 Nueva Pestaña: `Investigation Operations`
En `RuntimeIncidentDossier.tsx`, se agrega la pestaña **Investigation Operations**:

```
┌────────────────────────────────────────────────────────────────────────┐
│ INVESTIGATION OPERATIONS (SOAR Diagnostic Playbook)                    │
│ Active Playbook: pbk_process_identity_conflict_v1                      │
├────────────────────────────────────────────────────────────────────────┤
│ DIAGNOSTIC WORKFLOW STATUS                                             │
│ Tasks Proposed: 2 · Awaiting Approval: 1 · Completed: 1 · Failed: 0   │
├────────────────────────────────────────────────────────────────────────┤
│ RECOMMENDED DIAGNOSTIC TASKS                                           │
│                                                                        │
│ [P1] Query Historical Process Lineage for exec_agent_200               │
│      Capability: process.history_lookup · Risk: LOW                    │
│      Target: PID 14200 vs 10420 · Scope: Local SQLite Ledger           │
│      [✓ Auto-Approved by Policy Level 1] · Status: RESULT_VALIDATED    │
│      Outcome: Contradictory PIDs recorded in synthetic benchmark test. │
│                                                                        │
│ [P2] Inspect Container Namespace Inodes                                │
│      Capability: container.namespace_snapshot · Risk: MEDIUM           │
│      Target: PID 10420 · Scope: /proc/10420/ns                         │
│      [Requires Human Approval - Policy Level 2]                        │
│      [ Approve Task ]  [ Reject Task ]                                 │
├────────────────────────────────────────────────────────────────────────┤
│ STRUCTURED EVIDENCE RESULTS VIEWER                                     │
│ Ingested Evidence: 1 diagnostic snapshot added to investigation trail. │
│ Reanalysis Triggered: Hypothesis updated to LAB_FIXTURE_CONFIRMED.     │
└────────────────────────────────────────────────────────────────────────┘
```

### 10.2 Pantalla de Administración: `Runtime Command Permissions`
Ubicada en `/admin/runtime/permissions`, permite al propietario del tenant:
- Seleccionar el nivel global (Nivel 0 a Nivel 2).
- Habilitar/deshabilitar capacidades individualmente mediante toggles tipo switch.
- Definir límites de tasa de ejecución (ej. máximo 50 tareas diagnósticas por hora por nodo).
- Auditar cada tarea ejecutada con identidad del solicitante y timestamp.

---

## 11. Fase 10: Matriz de Pruebas de Aceptación (14 Criterios de Validación)

1. **`TEST-SEC-01` (Rechazo Cross-Tenant)**: Una tarea emitida para `tenant_A` firmada o dirigida hacia un agente de `tenant_B` es rechazada inmediatamente.
2. **`TEST-SEC-02` (Rechazo de Agente Inválido)**: Si `agent_id` no coincide con el host local, el agente no la procesa.
3. **`TEST-SEC-03` (Expiración Temporal)**: Tareas con `now() > expires_at` devuelven `EXPIRED` sin ejecutar adaptadores.
4. **`TEST-SEC-04` (Protección Anti-Replay)**: Un `nonce` repetido devuelve `REPLAY_ATTACK_DETECTED` y genera alerta de seguridad.
5. **`TEST-SEC-05` (Idempotencia)**: Una segunda llamada con misma `idempotency_key` devuelve el resultado previo sin re-ejecutar.
6. **`TEST-SEC-06` (Capacidad Deshabilitada)**: Si `host.clock_status` está en DENY en la política local, la tarea falla con `CAPABILITY_LOCALLY_PROHIBITED`.
7. **`TEST-SEC-07` (Parámetros no Autorizados)**: Parámetros que no cumplen el JSON schema de la capacidad son rechazados en validación.
8. **`TEST-SEC-08` (Violación de Límite de Salida)**: Salidas que excedan `max_output_bytes` se truncan limpiamente emitiendo `PARTIAL_RESULT`.
9. **`TEST-SEC-09` (Redacción de Secretos)**: Parámetros o paths que contengan patrones de tokens/claves son enmascarados antes de transmitirse.
10. **`TEST-SEC-10` (Desconexión de Agente)**: Tareas despachadas a un agente desconectado transicionan a `TIMED_OUT` tras el SLA configurado.
11. **`TEST-SEC-11` (Aislamiento de Perímetro)**: No se abren puertos TCP en el host; la entrega se realiza 100% sobre HTTP polling saliente.
12. **`TEST-SEC-12` (Imposibilidad de Shell)**: Cadenas que incluyan caracteres de concatenación shell (`|`, `;`, `&&`, `$()`) en campos de texto fallan la validación sintáctica de la capacidad.
13. **`TEST-SEC-13` (Trazabilidad Forense)**: Todo resultado diagnóstico devuelto incluye su `result_digest` SHA-256 inmutable.
14. **`TEST-SEC-14` (Re-análisis de Hipótesis)**: La incorporación del resultado en Cloud dispara automáticamente el motor de reanálisis para actualizar las hipótesis del caso.

---

## 12. Conclusión y Hoja de Ruta de Implementación

Esta especificación transforma a Sentinel de un receptor estático de logs en una **plataforma activa de investigación forense gobernada**.

### Hoja de Ruta Propuesta (Phased Rollout):
- **Sprint 1 (Fundación Pasiva)**: Registro de Capacidades tipadas (Fase 2) y Esquemas de Permisos del Cliente (Fase 3).
- **Sprint 2 (Protocolo de Diagnóstico Read-Only)**: Despacho de tareas de solo lectura de Nivel 1 y Nivel 2 (Fase 4 y 5) sobre el canal saliente de Runtime.
- **Sprint 3 (Integración en Dossier)**: Pestaña `Investigation Operations` en el panel de Cloud y re-análisis automático de casos sintéticos (Fase 6, 7 y 9).
- **Sprint 4 (Respuesta Activa R2/R3)**: Una vez consolidada y auditada la telemetría diagnóstica, se someterá a revisión independiente el módulo de mitigación activa.
