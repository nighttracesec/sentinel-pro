import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { canonicalJson } from './incident-ingest';
import { PLAYBOOK_REGISTRY, type InvestigationPlaybookId } from './investigation-orchestrator';
import { classifyDestination } from './analyze-incident';

export const HOST_INVESTIGATION_PLAYBOOKS = Object.freeze(
  Object.values(PLAYBOOK_REGISTRY)
    .filter((item) => item.adapter_type === 'HOST_DISPATCH' && item.authorization_level === 'L0_PASSIVE_READ')
    .map((item) => item.playbook_id),
);

const PID_PLAYBOOKS = new Set([
  'LINUX.PROCESS.IDENTITY', 'LINUX.PROCESS.TREE', 'LINUX.PROCESS.HISTORY',
  'LINUX.NETWORK.SOCKETS', 'LINUX.CONTAINER.NAMESPACES', 'LINUX.CONTAINER.MOUNTS',
]);
const PATH_PLAYBOOKS = new Set(['LINUX.FILE.METADATA', 'LINUX.FILE.ACCESS_HISTORY']);
const NETWORK_PLAYBOOKS = new Set(['LINUX.NETWORK.CONNECTION_HISTORY', 'LINUX.NETWORK.CONNECTIONS']);
const VALID_BOOT_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

export type IncidentAnchors = {
  boot_ids: string[];
  pids: number[];
  exec_ids: string[];
  paths: string[];
  destinations: Array<{ ip: string; port: number | null }>;
};

export function deriveIncidentAnchors(value: unknown): IncidentAnchors {
  const result: IncidentAnchors = { boot_ids: [], pids: [], exec_ids: [], paths: [], destinations: [] };
  const seen = new Set<object>();
  let visited = 0;
  const add = <T>(items: T[], item: T) => { if (!items.some((existing) => JSON.stringify(existing) === JSON.stringify(item))) items.push(item); };
  const visit = (current: unknown, depth: number) => {
    if (depth > 12 || visited++ > 8000 || !current || typeof current !== 'object') return;
    if (seen.has(current)) return;
    seen.add(current);
    if (Array.isArray(current)) { for (const item of current.slice(0, 2000)) visit(item, depth + 1); return; }
    const object = current as Record<string, unknown>;
    const identity = object.process_identity && typeof object.process_identity === 'object'
      ? object.process_identity as Record<string, unknown> : null;
    const host = object.host_identity && typeof object.host_identity === 'object'
      ? object.host_identity as Record<string, unknown> : null;
    if (typeof host?.boot_id === 'string' && VALID_BOOT_ID.test(host.boot_id)) add(result.boot_ids, host.boot_id.toLowerCase());
    if (Number.isSafeInteger(identity?.pid) && Number(identity?.pid) > 0) add(result.pids, Number(identity?.pid));
    if (typeof identity?.exec_id === 'string' && identity.exec_id.length <= 512) add(result.exec_ids, identity.exec_id);
    for (const [key, item] of Object.entries(object)) {
      if (typeof item === 'string' && item.startsWith('/') && item.length <= 4096 &&
          /^(path|file_path|filename|executable_path)$/i.test(key)) add(result.paths, item);
      if (key === 'network_endpoint' && item && typeof item === 'object' && !Array.isArray(item)) {
        const endpoint = item as Record<string, unknown>;
        if (typeof endpoint.destination_ip === 'string' && isIP(endpoint.destination_ip)) {
          add(result.destinations, { ip: endpoint.destination_ip, port: Number.isInteger(endpoint.destination_port) ? Number(endpoint.destination_port) : null });
        }
      }
      visit(item, depth + 1);
    }
  };
  visit(value, 0);
  return result;
}

export function validateHostTaskScope(playbookId: string, input: unknown, anchors: IncidentAnchors): Record<string, unknown> {
  if (!HOST_INVESTIGATION_PLAYBOOKS.includes(playbookId as InvestigationPlaybookId)) throw new Error('HOST_PLAYBOOK_NOT_ALLOWED');
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('INVALID_TASK_SCOPE');
  const definition = PLAYBOOK_REGISTRY[playbookId as InvestigationPlaybookId];
  const source = input as Record<string, unknown>;
  const scope: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    if (value === null || value === undefined || value === '') continue;
    if (!definition.allowed_scope_keys.includes(key)) throw new Error('UNSUPPORTED_SCOPE_FIELD');
    scope[key] = value;
  }

  if (PID_PLAYBOOKS.has(playbookId)) {
    if (!Number.isSafeInteger(scope.pid) || Number(scope.pid) < 1 || Number(scope.pid) > 2_147_483_647) throw new Error('PID_REQUIRED');
    if (!anchors.pids.includes(Number(scope.pid))) throw new Error('PID_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
  }
  if (playbookId === 'LINUX.NETWORK.CONNECTIONS' && scope.pid !== undefined &&
      (!Number.isSafeInteger(scope.pid) || !anchors.pids.includes(Number(scope.pid)))) throw new Error('PID_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
  if (scope.boot_id !== undefined && (typeof scope.boot_id !== 'string' || !anchors.boot_ids.includes(scope.boot_id.toLowerCase()))) throw new Error('BOOT_ID_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
  if (playbookId === 'LINUX.PROCESS.HISTORY' && scope.exec_id !== undefined &&
      (typeof scope.exec_id !== 'string' || !anchors.exec_ids.includes(scope.exec_id))) throw new Error('EXEC_ID_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
  if (PATH_PLAYBOOKS.has(playbookId)) {
    if (typeof scope.path !== 'string' || !scope.path.startsWith('/') || scope.path.length > 4096) throw new Error('ABSOLUTE_PATH_REQUIRED');
    if (!anchors.paths.includes(scope.path)) throw new Error('PATH_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
    if (scope.pid !== undefined && (!Number.isSafeInteger(scope.pid) || !anchors.pids.includes(Number(scope.pid)))) throw new Error('PID_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
  }
  if (NETWORK_PLAYBOOKS.has(playbookId)) {
    if (scope.pid !== undefined && (!Number.isSafeInteger(scope.pid) || !anchors.pids.includes(Number(scope.pid)))) throw new Error('PID_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
    if (scope.destination_ip !== undefined && (typeof scope.destination_ip !== 'string' || !anchors.destinations.some((item) => item.ip === scope.destination_ip))) throw new Error('DESTINATION_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
    if (scope.destination_port !== undefined && (!Number.isInteger(scope.destination_port) || !anchors.destinations.some((item) => item.port === scope.destination_port))) throw new Error('PORT_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
    if (scope.pid === undefined && scope.destination_ip === undefined && scope.destination_port === undefined) throw new Error('NETWORK_FILTER_REQUIRED');
  }
  if (playbookId === 'LINUX.NETWORK.CONNECTIONS' && scope.pid === undefined && scope.destination_ip === undefined && scope.destination_port === undefined) throw new Error('NETWORK_FILTER_REQUIRED');
  if (playbookId === 'LINUX.SENSOR.HEALTH' && Object.keys(scope).length) throw new Error('SENSOR_HEALTH_SCOPE_MUST_BE_EMPTY');
  return scope;
}

export function hashTaskOutput(value: unknown): string {
  return createHash('sha256').update(canonicalJson(value), 'utf8').digest('hex');
}

type JsonRecord = Record<string, unknown>;
function obj(value: unknown): JsonRecord { return value && typeof value === 'object' && !Array.isArray(value) ? value as JsonRecord : {}; }

export function analyzeRuntimeTaskResult(playbookId: string, outputValue: unknown, input: {
  resultHash: string;
  evidenceRecordHash: string | null;
  completedAt: string;
}): JsonRecord {
  const output = obj(outputValue);
  const findings: JsonRecord[] = [];
  let nextSteps: string[] = [];
  let conclusion = 'The Runtime task result was received and interpreted against its registered read-only procedure.';
  const add = (code: string, title: string, detail: string, confidence: 'SUPPORTED' | 'LIMITED' | 'UNKNOWN' = 'SUPPORTED') => findings.push({ code, title, detail, confidence });

  if (playbookId === 'LINUX.PROCESS.IDENTITY') {
    if (output.observation_status === 'OBSERVED') add('LIVE_PROCESS_OBSERVED', 'Process was present at inspection time', `PID ${String(output.pid)} was readable when Runtime executed the task. This is a current snapshot and does not independently prove the earlier event attribution.`);
    else add('PROCESS_STATE_UNAVAILABLE', 'Current process state could not be established', String(output.reason || 'The process may have exited, PID access may be restricted, or the host could not read procfs.'), 'UNKNOWN');
    if (output.credentials && typeof output.credentials === 'object') add('CREDENTIALS_REPORTED', 'Kernel credential fields reported', 'UID/GID values are a host-time snapshot. They do not prove the credentials at the incident timestamp.', 'LIMITED');
    conclusion = 'This procedure reports current process identity metadata; it cannot reconstruct a process that has already exited.';
    nextSteps = ['Correlate the live PID and executable with the incident boot ID, process start time, and Runtime exec_id.', 'Check parent process identity and the service/workload owner at the event source time.', 'If the process has exited, use the local ledger and host audit logs; do not treat the missing PID as evidence of no activity.'];
  } else if (playbookId === 'LINUX.PROCESS.TREE') {
    const chain = Array.isArray(output.ancestors) ? output.ancestors.length : 0;
    add(chain ? 'PROCESS_ANCESTRY_OBSERVED' : 'PROCESS_ANCESTRY_UNAVAILABLE', chain ? 'Process ancestry sampled' : 'No ancestry chain returned', chain ? `${chain} current ancestor record(s) were read. Parent relationships can change as processes exit; the ledger timeline remains historical evidence.` : String(output.reason || 'No procfs ancestor records were readable.'), chain ? 'LIMITED' : 'UNKNOWN');
    conclusion = 'The process tree is a live procfs snapshot and should be correlated with the event’s exec_id and source timestamp.';
    nextSteps = ['Compare parent process and executable with the incident timeline and approved workload deployment.', 'Review systemd, container runtime, and authentication logs for the parent process start window.'];
  } else if (playbookId === 'LINUX.PROCESS.HISTORY' || playbookId === 'LINUX.FILE.ACCESS_HISTORY' || playbookId === 'LINUX.NETWORK.CONNECTION_HISTORY') {
    const count = Array.isArray(output.records) ? output.records.length : 0;
    add(count ? 'LOCAL_LEDGER_MATCHES' : 'NO_LOCAL_LEDGER_MATCHES', count ? 'Matching local evidence records found' : 'No matching local evidence records found', count ? `${count} record(s) matched the bounded query against Runtime’s local ledger.` : 'No matching record was present in the queried ledger window. This does not prove the activity did not occur; retention and telemetry coverage may be incomplete.', count ? 'LIMITED' : 'UNKNOWN');
    conclusion = 'These are historical Runtime ledger records. Event type semantics are preserved: an attempt is not a successful operation.';
    nextSteps = ['Open the linked source event and verify its original event family and return semantics.', 'Correlate matching event keys and ledger sequence with host audit/application logs for the same time window.'];
  } else if (playbookId === 'LINUX.NETWORK.SOCKETS' || playbookId === 'LINUX.NETWORK.CONNECTIONS') {
    const sockets = Array.isArray(output.sockets) ? output.sockets : [];
    const external = sockets.filter((item) => {
      const remote = obj(item).remote;
      const address = typeof obj(remote).ip === 'string' ? String(obj(remote).ip) : '';
      return address && classifyDestination(address).scope === 'PUBLIC_ROUTABLE';
    }).length;
    add(sockets.length ? 'LIVE_SOCKET_TABLE_OBSERVED' : 'NO_MATCHING_LIVE_SOCKETS', sockets.length ? 'Live socket table sampled' : 'No matching live sockets found', sockets.length ? `${sockets.length} socket row(s) were read at inspection time; ${external} peer(s) classify as publicly routable by address range only. No payload or transfer is established.` : 'No matching active socket row was present at inspection time. Closed connections are not visible in procfs.', sockets.length ? 'LIMITED' : 'UNKNOWN');
    conclusion = 'Socket state is a point-in-time observation. It cannot establish data transfer, remote receipt, or malicious intent.';
    nextSteps = ['For a listener or loopback peer, identify the owning service in the same network namespace and validate its expected role.', 'For a public peer, correlate the 5-tuple and timestamp with firewall, proxy, and DNS logs; a live socket does not prove bytes were sent.', 'Threat-intelligence lookup was not performed by this procedure.'];
  } else if (playbookId === 'LINUX.CONTAINER.NAMESPACES') {
    const comparisons = Object.values(obj(output.comparisons));
    const distinct = comparisons.filter((item) => obj(item).same_as_host_pid1 === false).length;
    add('NAMESPACE_RELATIONSHIP_SAMPLED', 'Namespace relationship sampled', `${distinct} namespace(s) differ from host PID 1 among ${comparisons.length} comparisons. Namespace separation is expected for containers and is not evidence of escape.` , 'LIMITED');
    conclusion = 'The report describes namespace identity only; a namespace difference does not establish a container breakout.';
    nextSteps = ['Compare the sampled namespaces with the workload deployment and container security profile.', 'Review privileged mode, host PID/network settings, and capability policy before calling this an isolation failure.'];
  } else if (playbookId === 'LINUX.CONTAINER.MOUNTS') {
    const indicators = Array.isArray(output.risk_indicators) ? output.risk_indicators : [];
    add(indicators.length ? 'MOUNT_RISK_INDICATORS' : 'MOUNT_TABLE_SAMPLED', indicators.length ? 'Sensitive mount indicators found' : 'Mount table sampled', indicators.length ? `${indicators.length} mount indicator(s) merit operator review. This is not proof of host compromise or container escape.` : 'No configured high-risk mount pattern was observed in the returned bounded mount table.', indicators.length ? 'LIMITED' : 'LIMITED');
    conclusion = 'Mount metadata can identify risky exposure, but does not establish that a process used the mount.';
    nextSteps = ['Verify whether any reported host path or container-runtime socket mount is required by the workload.', 'Review mount read/write and propagation settings against the approved deployment manifest.'];
  } else if (playbookId === 'LINUX.FILE.METADATA') {
    if (output.exists === true) add('FILE_METADATA_OBSERVED', 'Target file metadata observed', `The path exists and metadata was read; size ${String(output.size_bytes)} bytes, owner UID ${String(output.uid)}, mode ${String(output.mode_octal)}. No file content was opened or transferred.`, 'LIMITED');
    else add('FILE_METADATA_UNAVAILABLE', 'Target metadata unavailable', String(output.reason || 'The path did not exist or the Runtime account could not stat it.'), 'UNKNOWN');
    conclusion = 'File metadata can characterize the target but does not prove that the incident process opened or read it.';
    nextSteps = ['Correlate with FILE_OPEN_RESULT, FILE_READ, auditd, or application access logs to establish success and subsequent reads.', 'Compare owner, mode, inode, and modification time with the host baseline; do not infer content exposure from metadata.'];
  } else if (playbookId === 'LINUX.SENSOR.HEALTH') {
    const coverage = obj(output.telemetry_coverage);
    add('SENSOR_HEALTH_REPORTED', 'Runtime sensor health snapshot received', `Runtime state: ${String(output.observation_state || 'UNKNOWN')}; latest metric sample: ${String(coverage.latest_sample_at || 'not supplied')}. Missing counters remain unknown, not zero.`, 'LIMITED');
    conclusion = 'Cloud received an agent-reported sensor snapshot. This does not independently validate Tetragon or Runtime process integrity.';
    nextSteps = ['Resolve degraded/unknown counters and confirm Tetragon, Runtime, and policy health on the host.', 'Re-establish a clean observation window after service reconnect; mark the intervening telemetry gap as unknown.'];
  } else if (playbookId === 'LINUX.EVIDENCE.VERIFY') {
    const verification = obj(output.verification);
    add(verification.valid === true ? 'LOCAL_CHAIN_RECOMPUTATION_REPORTED_VALID' : 'LOCAL_CHAIN_RECOMPUTATION_REPORTED_INVALID', 'Local ledger chain recomputation reported', `Runtime reports ${String(verification.checked || 0)} records checked. Cloud did not independently recompute the chain because the canonical full ledger segment was not transferred.`, 'LIMITED');
    conclusion = 'This is an agent-reported integrity result. Independent Cloud verification requires a complete custody export and its canonical records.';
    nextSteps = ['Request a complete custody export containing canonical ledger records and manifest.', 'Verify the export independently and compare its terminal hash with the Cloud-received evidence reference.'];
  } else {
    add('TASK_OUTPUT_RECEIVED', 'Task output received', 'Cloud stored the result from the authenticated Runtime host and marks host observations as agent-reported.', 'LIMITED');
  }

  return {
    analyzer_version: 'runtime-task-review-v1',
    playbook_id: playbookId,
    status: 'COMPLETED',
    conclusion,
    findings,
    next_steps: nextSteps,
    provenance: {
      result_hash: input.resultHash,
      evidence_record_hash: input.evidenceRecordHash,
      completed_at: input.completedAt,
      evidence_status: 'AGENT_REPORTED_NOT_CLOUD_VERIFIED',
      raw_output_sha256: hashTaskOutput(outputValue),
    },
    limitations: ['The host token authenticates the submitting Runtime credential, not host integrity.', 'Cloud did not independently query the kernel; returned observations are agent-reported.', 'No finding from this read-only task authorizes automatic containment.'],
  };
}
