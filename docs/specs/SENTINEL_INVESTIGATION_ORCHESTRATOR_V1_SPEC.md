# Sentinel Investigation Orchestrator v1

**Status:** Design specification; host task execution is not enabled in the current deployment  
**Scope:** Deterministic, evidence-driven investigations between Sentinel Cloud and Sentinel Runtime  
**Safety baseline:** A0 + A1 available; A2 requires the durable task channel and Runtime executor; A3 response is out of scope

## 1. Product contract

Sentinel Cloud should turn a Runtime incident into a defensible investigation packet: what was observed, what the evidence supports, what remains unknown, what Cloud actually analyzed, and what bounded procedure should run next. The orchestrator must distinguish a recommendation from an authorization, a dispatched task, a completed host operation, and a validated result.

It is deterministic. An LLM may later help an analyst navigate results, but it must not select host operations, modify scope, or convert uncertain evidence into a finding.

The system must never claim a host query ran unless Runtime returns a result tied to a Cloud-issued task. A Runtime host token authenticates the submitting agent; by itself it does not prove that the host or agent is uncompromised.

## 2. Operating levels

| Level | Operation | Default |
|---|---|---|
| A0 | Build an evidence-derived investigation plan and identify missing facts | Automatic |
| A1 | Run deterministic Cloud-local analysis over received data | Automatic when plan entitlement and quota permit; one billable pulse per completed analysis |
| A2 | Run a registered, bounded, read-only Runtime procedure | Disabled until queue, authorization, and executor gates pass |
| A3 | Containment, deletion, isolation, credential changes, or other host mutation | Separate future product gate; disabled |

Runtime `observe-only`/`monitor_only` means the sensor does not take response actions. It does **not** mean telemetry is hidden or Cloud analysis is disabled. The actual fields available still depend on the active sensor policies and capture options.

## 3. Evidence and result vocabulary

Every case and procedure uses explicit, non-interchangeable states:

- `investigation_priority`: `P0`, `P1`, or `P2`.
- `execution_location`: `CLOUD_LOCAL` or `RUNTIME_HOST`.
- `dispatch_eligibility`: `ELIGIBLE`, `SUPPRESSED_SYNTHETIC`, `BLOCKED_POLICY`, or `EXECUTOR_UNAVAILABLE`.
- `authorization_status`: `NOT_REQUIRED`, `PENDING`, `APPROVED`, or `DENIED`.
- `execution_status`: `NOT_STARTED`, `QUEUED`, `LEASED`, `RUNNING`, `COMPLETED`, `FAILED`, `EXPIRED`, or `TIMED_OUT`.
- `result_validation`: `NOT_VALIDATED`, `STRUCTURE_VALID`, `PROVENANCE_VALID`, `INTEGRITY_VALID`, or a specific failure state. A format-valid SHA-256 string is not an integrity verdict.

The UI must display these independently. A P0 recommendation may be suppressed; an approved task may fail; a completed Runtime result may remain agent-reported rather than independently verified.

## 4. Cloud ↔ Runtime architecture

1. **Evidence normalizer** stores bounded source records and field-level provenance, including source event key, JSON path, event/source time, clock assumptions, and transformations.
2. **Deterministic planner** maps facts and gaps to versioned playbooks with explicit preconditions, scope schemas, permissions, output limits, and stop conditions.
3. **Governance engine** verifies tenant, enrolled host, environment, synthetic-fixture status, plan entitlement, policy, scope, quota, and any required operator approval.
4. **Durable Cloud task queue** stores work in shared transactional storage. A process-local map is not a queue.
5. **Reverse outbound polling** lets Runtime request tasks over authenticated HTTPS. Cloud derives host and organization from the verified Runtime token; request-body `host_id` is never authoritative.
6. **Runtime capability executor** accepts only signed/versioned registry IDs and validated typed parameters. It invokes fixed library functions; it never evaluates shell strings, scripts, binaries, or model-generated commands.
7. **Result validator and evidence ledger** validate task ID, host binding, nonce, schema/version, time bounds, size, redaction, and idempotency before accepting output.
8. **Cloud re-analysis** updates the case only from validated result fields, preserves the prior report, records what changed, and stops when the evidence is unavailable or investigation budget is exhausted.

### Task lifecycle

`PLANNED → AUTHORIZED → PENDING → LEASED → RUNNING → COMPLETED | FAILED | TIMED_OUT | EXPIRED | REJECTED`

Task creation, lease claim, result submission, and finalization must be durable and atomic. Polling must use a lease with expiry and bounded retry; concurrent Cloud instances must not deliver the same task as two active leases. Result submission is idempotent by task ID plus nonce. Expired, revoked, wrong-host, wrong-tenant, replayed, oversized, or unknown-version work is rejected and audited.

### Minimum task record

`task_id`, `tenant_id`, `incident_id`, `host_id`, `playbook_id`, `playbook_version`, canonical typed `scope`, `scope_sha256`, `authorization_policy_id`, `approved_by`/approval record, `created_at`, `expires_at`, `lease_id`, `lease_expires_at`, `attempt_count`, `nonce`, `status`, `result_sha256`, `result_validation`, and append-only audit timestamps. Secrets and raw command strings are prohibited from scope.

## 5. Initial read-only playbook catalog

Each playbook must have a separately versioned input/output JSON schema, supported OS/kernel constraints, permission profile, maximum runtime/output, redaction, evidence source, and explicit unsupported-result behavior.

| Package | Purpose and limits | Required evidence / stop condition |
|---|---|---|
| Process Identity & Lineage | Resolve host PID vs namespace PID, exec identity, parent chain, start time, and PID reuse; do not correlate on PID alone | Use historical ledger records first. Current `/proc` state cannot prove historical state. Stop with `HISTORICAL_CONTEXT_UNAVAILABLE` when the process exited and no history was retained. |
| Suspicious Network | Review matching connection state/history, namespace, peer, and available connect/send results | A connect attempt is not a successful connection; send acceptance is not remote receipt. Stop when socket ownership/history is unavailable. |
| Sensitive File Access | Check event outcomes and file metadata/permissions/mount context | Never read file contents, credentials, keys, or secrets. Attempt events do not establish open/read success. |
| Container Boundary | Inspect PID/mount/network namespace and cgroup identifiers relevant to the event | Scope to the event's process identity and time. Current namespace state is not historical proof. |
| Credential Access | Correlate sensitive-path events, process identity, user context, metadata, and auth records if collected | Never read credential contents. Explicitly separate access attempt, successful open, read, and credential use. |
| Host Persistence | Inspect bounded metadata for systemd units, scheduled tasks, and startup configuration | No file content collection by default. Do not disable, delete, or alter persistence. Report coverage gaps and time-of-check. |
| Evidence & Observability | Cloud reviews received evidence; Runtime can separately report current sensor state and local chain segment | Cloud-local historical review is not a live sensor query. Full chain recomputation requires all original canonical records; otherwise return `INCOMPLETE_INPUT`, not `VERIFIED`. |

Additional Cloud-local procedures are distinct:

- `CLOUD.RUNTIME.OBSERVABILITY_REVIEW` evaluates only heartbeats, gaps, and loss counters already received by Cloud.
- `LINUX.SENSOR.HEALTH` requests a live bounded Runtime report; it is a host dispatch.
- `CLOUD.EVIDENCE.CHAIN_RECOMPUTE` recomputes only when the complete canonical record segment is present.
- `CLOUD.FIXTURE.VALIDATE` checks an explicitly marked synthetic fixture, never host integrity.

## 6. Synthetic and tenant safety

- Synthetic classification uses explicit fixture metadata and Cloud-authenticated enrollment metadata. Actor string shape, rule name, PID, or a user-supplied scenario label alone must not suppress or enable host dispatch.
- `ai_runner` and explicit synthetic markers suppress every `RUNTIME_HOST` task. Cloud-local fixture validation remains isolated to fixture records.
- Every task is bound server-side to one incident, tenant, and enrolled host. Cross-tenant and cross-host scopes are impossible by construction.
- The Runtime token is not a task authorization. Cloud must enforce playbook policy and approval independently.
- No response action is authorized by this v1 design. `autoContain=false` remains enforced.

## 7. Budgets and privacy

Initial hard caps: at most 8 tasks per incident, 2 concurrent tasks per host, 30 seconds per host procedure, 30 seconds total investigation wall time, 256 KiB per result, 2 retries for transient transport failures, and a fixed maximum number of A1 analyses per incident. Quota reservation must be idempotent and finalized only once.

Runtime captures process arguments only when explicitly enabled by the customer. Arguments may contain credentials; redact before Cloud transport, never collect process environment or file contents, and retain any unredacted local evidence under restrictive host permissions and a documented retention policy. Record redaction counts and the field path; do not claim a redacted value was absent at source.

## 8. Evidence integrity and timing

For each procedure, record request time, host start/end time, Cloud receipt time, clock source/offset when known, Runtime version, playbook version, capability support, result digest, and validation outcome. Preserve raw reported timestamps and normalized timestamps separately. Do not report receipt delay as detection latency.

Cloud may verify its own stored payload digest and recompute a chain only from all canonical input records. It must label Runtime-originated hashes as agent-reported unless the corresponding records and algorithm are independently available. External timestamp anchoring is a separate optional service and must be shown as absent when not performed.

## 9. Rollout gates

1. **A0/A1:** planner output and Cloud deterministic evidence report have stable schemas, provenance paths, known limitations, quota behavior, and auditable analyzer versions.
2. **A2 staging:** durable migration and atomic lease operations; per-host token binding; synthetic suppression; registry-only executor; result schema validation; replay/expiry tests; resource caps; operator-visible audit trail.
3. **A2 limited release:** opt-in per tenant and host, one or two reviewed read-only playbooks first, measured CPU/event impact, loss counters, and rollback switch.
4. **A3:** separate security review, approvals, response semantics, dry-run, rollback, and customer policy. Not implied by A2.

## 10. Acceptance criteria before any host task is enabled

- Restarting or scaling Cloud does not lose a task or create duplicate active leases.
- A revoked token, wrong host, wrong tenant, expired task, replayed nonce, modified scope, unsupported playbook version, or synthetic incident cannot dispatch or finalize work.
- Runtime rejects unknown playbook IDs, extra scope keys, invalid identifiers, excessive time/output limits, and any arbitrary command/script field.
- A task result includes a schema version and provenance for every returned field; Cloud rejects malformed or oversized results and displays a precise validation state.
- A process that exited before the query yields an explicit historical-data limitation, never a fabricated current snapshot.
- Cloud-local observability review and live Runtime sensor health are separately named, authorized, billed, and presented.
- Full-ledger verification requires complete records; a pair of hashes or valid-looking hex strings cannot produce `INTEGRITY_VALID`.
- Every UI action accurately states whether it is a recommendation, local analysis, queued host task, or completed result.

## 11. Current deployment state

The current Cloud deployment has deterministic evidence analysis and recommendation generation. Its incident task API and Runtime task polling/result endpoints return `503` with `RECOMMENDATION_ONLY`; no host procedure is created or sent. Runtime is configured locally for Tetragon observation, bounded argument capture, loss metrics, and Cloud incident publishing. This lab profile does not enable containment and must not be copied fleet-wide without volume and privacy review.
