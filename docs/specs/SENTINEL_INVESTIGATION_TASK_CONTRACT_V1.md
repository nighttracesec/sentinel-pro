# SENTINEL GOVERNED INVESTIGATION TASK PROTOCOL & CONTRACT (v1.0)

**Document ID:** `SPEC-SENTINEL-TASK-001`  
**Classification:** Normative Engineering Specification  
**Status:** Implemented locally / staged for database migration and host rollout
**Effective Date:** 2026-11-11  
**Target Systems:** Sentinel Cloud (`sentinel-cloud`), Sentinel Runtime (`sentinel-runtime`)

---

## Implementation addendum v1.1 — effective contract (2026-11-11)

This addendum supersedes any conflicting examples below. The first implementation is an outbound, durable, operator-dispatched **L0 read-only** channel. The Cloud migration `20261111000001_runtime_investigation_tasks.sql` creates the durable task store, task leases, nonce-bound result state, and the atomic `SKIP LOCKED` host claim function. The `Map` in `investigation-orchestrator.ts` remains a legacy unit-test prototype and is not used by API routes.

### Host permissions and execution boundary

- Runtime remains a dedicated unprivileged Linux service. It receives no shell, `sudo`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, signal, write, or containment capability.
- Runtime executes an immutable local registry of fixed playbook IDs. Each task is limited to L0, expires after 15 minutes, gets a 90-second delivery lease (up to three claims), and is bounded by the registered playbook timeout/output maximum.
- Runtime reads only selected `/proc` metadata, the exact evidence-derived target's metadata via `lstat`, or its own evidence ledger. It does not read `cmdline`, `environ`, target file contents, packets, or socket payloads.
- Cloud discards caller-supplied host IDs, ties dispatch to the incident's enrolled host, blocks synthetic fixtures, and validates every requested PID, path, and network peer against the incident evidence. PID inspection requires a unique incident boot ID. Runtime independently checks the boot ID and its local ledger before reading host state.
- An inaccessible or exited process/path produces a partial or unknown observation, never a clean bill of health. Socket state is a point-in-time snapshot, and `*_ATTEMPT` remains an attempt.
- Cloud recomputes the canonical output SHA-256, stores the full bounded output and a deterministic `runtime-task-review-v1` summary, and labels the result `AGENT_REPORTED_NOT_CLOUD_VERIFIED`. Hashes and a Runtime token do not establish host or agent integrity.
- The host task channel requires the Runtime `--investigation-tasks` opt-in and a recent authenticated capability heartbeat. Remove this flag to disable Cloud dispatch. Cloud-local analysis does not use this endpoint. L1–L3 are not implemented and cannot be queued.

The executable catalog is the Linux subset of `PLAYBOOK_REGISTRY`: process identity/tree/history, network sockets/connections/history, namespaces/mounts, file metadata/access history, sensor health, and evidence chain verification. Detailed Linux installation and least-privilege guidance lives in `sentinel-runtime/packaging/systemd/README.md`.

### API contract implemented

`POST /api/runtime/tasks/poll` takes the host token in `Authorization: Bearer` and a small body containing `agent_version` and the fixed Runtime `capabilities`. The server authenticates the token, persists the heartbeat/capabilities, and atomically claims at most four supported pending tasks for that token's host. `host_id` in the request is neither needed nor authoritative. A disabled executor receives an empty successful poll.

Each task includes `task_id`, `incident_id`, `expected_boot_id`, `playbook_id`, `playbook_version`, `governance_level=L0_PASSIVE_READ`, evidence-derived `scope`, a 128-bit `nonce`, `expires_at`, `timeout_ms`, and `max_output_bytes`.

`POST /api/runtime/tasks/{task_id}/result` includes the same task ID/nonce, `COMPLETED` or `FAILED`, start/complete times, duration, output (on success), canonical output SHA-256, local ledger sequence/hash, and Runtime version. Cloud verifies host ownership, lease/expiry, nonce, status transition, output bounds, and digest before writing the result. Repeated identical results are idempotently acknowledged; conflicting or replayed results return `409`.

Admin `GET /api/admin/runtime/incidents/{incident_id}/tasks` returns queue state, Runtime capability freshness, stored result, and Cloud interpretation. `POST` accepts one registered host playbook and a scoped parameter object. Cloud-local playbooks are intentionally not sent to the host. Non-admin customers need a plan that includes Runtime incident intelligence and reserve one API analysis pulse for each dispatched host playbook; the founder/admin path is not billed.

**Rollout gate:** apply the Supabase migration before enabling the unit flag. Until the migration is live and the agent has reported capabilities within 120 seconds, the UI reports Runtime as not ready and rejects dispatch. Database migration and production rollout are separate from this local code implementation.

## 1. Executive Summary & Purpose

The **Sentinel Governed Investigation Task Protocol** defines the cryptographic, procedural, and behavioral contract between Sentinel Cloud and Sentinel Runtime agents deployed on host/cluster infrastructure.

### The Problem Addressed
In traditional EDR and agentic security systems, remote investigative enrichment has suffered from two fatal architectural antipatterns:
1. **Unchecked Remote Command Execution (RCE):** The cloud controller sends arbitrary shell scripts or CLI commands (e.g., `bash -c "<arbitrary_command>"`) to the host agent, effectively turning the security agent into an attacker-accessible backdoor.
2. **Insecure Inbound Listeners:** Agents open listening ports (TCP/HTTP/gRPC) on customer hosts, expanding the external attack surface and violating zero-trust network boundaries.

### The Sentinel Solution
Sentinel implements **Governed Reverse Outbound Investigation**:
* **Reverse Outbound Polling Only:** Sentinel Runtime initiates all network transactions outbound via TLS to Sentinel Cloud. No inbound listening ports are exposed on the host.
* **Strict Typed Playbook Registry:** Cloud and Runtime code accept only registered playbook identifiers and reject unsupported scope keys. This software boundary is not a cryptographic attestation of the host.
* **Governance Boundary:** Only **L0_PASSIVE_READ** is implemented. Containment and destructive response levels are not dispatchable.
* **Nonce & Replay Prevention:** Each task carries a random 128-bit hex nonce and bounded expiry. Cloud binds results to the stored task, host, nonce, status, and lease; this prevents ordinary replay but is not hardware or agent attestation.

---

## 2. Governance & Host Permission Boundary

Only `L0_PASSIVE_READ` is implemented and dispatchable. Cloud tasks require an authenticated, operator-initiated request for an enrolled host and a registered playbook. L0 procedures do not change host state.

| Level | Current status | Runtime permission |
| :--- | :--- | :--- |
| `L0_PASSIVE_READ` | Implemented | Fixed read-only handlers; no shell, signals, file writes, packet capture, or content collection |
| `L1`–`L3` | Not implemented | No task can request isolation, termination, memory/disk acquisition, or destructive response |

Runtime is intended to run as the dedicated unprivileged `sentinel-runtime` account with an empty Linux capability set and systemd hardening. Do not grant root, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, broad sudo, or shell execution to make a field visible. Restricted procfs or systemd namespaces may make observations partial; the result must remain `UNKNOWN`/unavailable rather than being promoted to a negative finding. See `sentinel-runtime/packaging/systemd/README.md` for installation, optional visibility controls, and the exact effect of `--investigation-tasks`.

## 3. Registered L0 Runtime Playbooks

Cloud and Runtime use the same host-dispatch catalog. Scopes are derived from and checked against incident evidence by Cloud, then rechecked against the local Runtime ledger for process, path, and destination anchors. Runtime also enforces the boot ID for PID-bound work.

| Playbook | Read-only observation |
| :--- | :--- |
| `LINUX.PROCESS.IDENTITY` | Current `/proc` identity, credentials, executable link, start time, and namespace IDs; no argv/environment |
| `LINUX.PROCESS.TREE` | Bounded current ancestor chain; not a historical process tree |
| `LINUX.PROCESS.HISTORY` | Boot-scoped process records from the local Runtime ledger |
| `LINUX.NETWORK.SOCKETS` | Current process socket descriptors and matching procfs socket rows; no packets or payloads |
| `LINUX.NETWORK.CONNECTIONS` | Current socket rows filtered by evidence-derived PID/IP/port; no network probes |
| `LINUX.NETWORK.CONNECTION_HISTORY` | Boot-scoped network records from the local Runtime ledger |
| `LINUX.CONTAINER.NAMESPACES` | Namespace identifiers compared with host PID 1; namespace differences alone do not prove escape |
| `LINUX.CONTAINER.MOUNTS` | Bounded `/proc/<pid>/mountinfo` metadata and configured mount indicators |
| `LINUX.FILE.METADATA` | `lstat` metadata for an absolute evidence-derived path; no target-file contents |
| `LINUX.FILE.ACCESS_HISTORY` | Boot-scoped file events from the local Runtime ledger |
| `LINUX.SENSOR.HEALTH` | Latest locally reported health/loss sample and Runtime collector state; unavailable counters remain unknown |
| `LINUX.EVIDENCE.VERIFY` | Recomputes the local SQLite evidence chain in a worker; Cloud still labels the result agent-reported until an independent custody export is verified |

Timeout and output limits come from the registered playbook definition in Cloud and are capped again by Runtime's immutable local registry. Runtime advertises only the playbooks compiled into its current build. Cloud-local analyzers are separate and are never sent to the host.

---

## 4. API Specification & Data Schemas

### 4.1 Agent Task Polling

- Endpoint: POST /api/runtime/tasks/poll
- Authentication: Authorization: Bearer <enrolled Runtime host token>. Cloud derives the host from this token; a body-supplied host ID is not authoritative.
- Request:

```json
{
  "agent_version": "0.2.0",
  "capabilities": {
    "investigation_tasks": true,
    "playbooks": ["LINUX.PROCESS.IDENTITY", "LINUX.EVIDENCE.VERIFY"]
  }
}
```

- Successful response: ok, host_id, polled_at, task_count, state and up to four tasks. A task contains task_id (inv_task_ plus 24 hex characters), incident_id, expected_boot_id, playbook_id, playbook_version, governance_level (L0_PASSIVE_READ), evidence-derived scope, a 32-hex nonce, created_at, expires_at, timeout_ms, max_output_bytes, claim attempt, limits and authorization (OPERATOR_DISPATCHED).
- If task execution is disabled or no supported playbook is advertised, Cloud returns an empty successful poll and records the capability heartbeat. Polling is outbound from Runtime; Cloud opens no host connection.

### 4.2 Agent Task Result Submission

- Endpoint: POST /api/runtime/tasks/{taskId}/result
- Authentication: The same enrolled Runtime host token. Cloud verifies that the task belongs to that token's host, is dispatched and leased, is not expired, and has the matching nonce.
- A completed result contains task_id, nonce, status COMPLETED, started_at, completed_at, execution_duration_ms, bounded output_data, SHA-256 result_hash over canonical JSON, optional local evidence_sequence and evidence_record_hash, and agent_version.
- A failed result contains task_id, nonce, status FAILED, timestamps, bounded duration, error_code, error_reason, and optional local evidence sequence/hash.
- Cloud recomputes the output digest and creates a deterministic playbook-specific interpretation. Stored results remain labeled AGENT_REPORTED_NOT_CLOUD_VERIFIED; a matching digest proves only correspondence between the received bytes and digest, not host or Runtime integrity.

### 4.3 Operator Task API

GET /api/admin/runtime/incidents/{incidentId}/tasks returns task history, Runtime capability freshness, registered playbooks, and Cloud interpretation. POST accepts one registered host playbook and a scoped parameter object. Cloud-local playbooks are never sent to the host. Non-admin customers need a plan with Runtime incident intelligence and reserve one API analysis pulse per dispatched host playbook; the founder/admin path is not billed. A task requires an enrolled host heartbeat within 120 seconds with that playbook advertised.

## 5. Security & Threat Mitigation Architecture

1. Replay and lease checks: Cloud binds each result to the stored host/task/nonce and active dispatch lease. Identical terminal results can be acknowledged idempotently; conflicting or stale results are rejected.
2. Scope validation: Cloud rejects unsupported keys and requires PID, path, and network filters to match incident evidence anchors. Runtime validates the fixed scope schema again and checks local ledger evidence and boot identity where applicable.
3. Fail-closed execution: Unknown playbooks, unsupported governance levels, mismatched boot IDs, out-of-scope targets, expired tasks, and output-limit violations fail without performing an inspection outside the registered procedure.
4. No arbitrary command execution: L0 handlers do not invoke a shell or child process. They read bounded procfs metadata, lstat metadata, or the local Runtime ledger. These task procedures do not collect argv/environment, target file contents, packets, or payloads.
5. Evidence limitation: Cloud authenticates the Runtime host token and validates the submitted digest, but does not independently attest the host, kernel, local socket, or ledger. Independent chain verification requires a complete custody export and separate recomputation.

## 6. Implementation References
- **Cloud Task Orchestrator:** `src/lib/runtime/investigation-orchestrator.ts`
- **Cloud Task Polling API:** `src/app/api/runtime/tasks/poll/route.ts`
- **Cloud Task Result API:** `src/app/api/runtime/tasks/[taskId]/result/route.ts`
- **Cloud Admin Enqueue API:** `src/app/api/admin/runtime/incidents/[incidentId]/tasks/route.ts`
