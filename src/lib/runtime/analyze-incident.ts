import { createHash } from 'node:crypto';
import { classifySyntheticFixture } from './synthetic-fixture';
import { isIP } from 'node:net';
import { canonicalJson } from './incident-ingest';

export const RUNTIME_ANALYZER_VERSION = 'runtime-evidence-analysis-v5.1';
const MAX_ANALYZED_OBSERVATIONS = 32;
type JsonRecord = Record<string, unknown>;
type EvidenceRef = { evidence_record_hashes: string[]; source_event_keys: string[] };

export type RuntimeObservation = {
  item: JsonRecord;
  event: JsonRecord;
  proof: JsonRecord;
  payload: JsonRecord;
  identity: JsonRecord;
  hostIdentity: JsonRecord;
  eventType: string;
  key: string | null;
  hash: string | null;
  timestamp: string | null;
  processKey: string | null;
  binary: string | null;
  command: string | null;
};

function record(value: unknown): JsonRecord {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as JsonRecord : {};
}

function list(value: unknown): JsonRecord[] {
  return Array.isArray(value) ? value.filter(item => item && typeof item === 'object' && !Array.isArray(item)) as JsonRecord[] : [];
}

function asText(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

function boundedText(value: unknown, maxLength = 512): string | null {
  const text = asText(value);
  return text ? text.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, maxLength) : null;
}

function safeInteger(value: unknown): number | null {
  const parsed = typeof value === 'string' && /^-?[0-9]+$/.test(value) ? Number(value) : value;
  return typeof parsed === 'number' && Number.isSafeInteger(parsed) ? parsed : null;
}

function eventTimestamp(event: JsonRecord): string | null {
  const timestamps = record(event.timestamps);
  const value = timestamps.source_timestamp ?? event.timestamp;
  return typeof value === 'string' || typeof value === 'number' ? String(value) : null;
}

function timestampMs(value: string | null): number | null {
  if (!value) return null;
  if (/^\d{10,20}$/.test(value)) {
    const numeric = Number(value);
    if (!Number.isFinite(numeric)) return null;
    if (value.length >= 16) return numeric / 1e6;
    if (value.length >= 13) return numeric;
    return numeric * 1000;
  }
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

export interface DestinationClassification {
  scope: 'LOOPBACK' | 'PRIVATE_OR_LINK_LOCAL' | 'DOCUMENTATION_BENCHMARK' | 'PUBLIC_ROUTABLE' | 'HOSTNAME_UNRESOLVED' | 'NOT_SUPPLIED';
  address_classification: string;
  rfc_reference: string | null;
  threat_intelligence_status: 'NOT_QUERIED';
  malicious_attribution: 'UNCONFIRMED' | 'SIMULATED_BENCHMARK_TARGET' | 'NOT_APPLICABLE';
}

export function classifyDestination(value: string | null): DestinationClassification {
  if (!value) return {
    scope: 'NOT_SUPPLIED',
    address_classification: 'NOT_SUPPLIED',
    rfc_reference: null,
    threat_intelligence_status: 'NOT_QUERIED',
    malicious_attribution: 'NOT_APPLICABLE',
  };

  const host = value.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (host === 'localhost') return {
    scope: 'LOOPBACK',
    address_classification: 'LOOPBACK_LOCALHOST',
    rfc_reference: 'RFC 1122',
    threat_intelligence_status: 'NOT_QUERIED',
    malicious_attribution: 'NOT_APPLICABLE',
  };

  if (isIP(host) === 4) {
    const octets = host.split('.').map(Number);
    if (octets[0] === 127) return {
      scope: 'LOOPBACK',
      address_classification: 'LOOPBACK_IPV4',
      rfc_reference: 'RFC 1122 Section 3.2.1.3',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'NOT_APPLICABLE',
    };
    // RFC 5737 Special-Purpose Documentation Blocks (TEST-NET-1, 2, 3)
    if (octets[0] === 192 && octets[1] === 0 && octets[2] === 2) return {
      scope: 'DOCUMENTATION_BENCHMARK',
      address_classification: 'TEST-NET-1_DOCUMENTATION_BENCHMARK',
      rfc_reference: 'RFC 5737 Section 3',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'SIMULATED_BENCHMARK_TARGET',
    };
    if (octets[0] === 198 && octets[1] === 51 && octets[2] === 100) return {
      scope: 'DOCUMENTATION_BENCHMARK',
      address_classification: 'TEST-NET-2_DOCUMENTATION_BENCHMARK',
      rfc_reference: 'RFC 5737 Section 3',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'SIMULATED_BENCHMARK_TARGET',
    };
    if (octets[0] === 203 && octets[1] === 0 && octets[2] === 113) return {
      scope: 'DOCUMENTATION_BENCHMARK',
      address_classification: 'TEST-NET-3_DOCUMENTATION_BENCHMARK',
      rfc_reference: 'RFC 5737 Section 3',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'SIMULATED_BENCHMARK_TARGET',
    };
    // RFC 1918 Private Ranges
    if (octets[0] === 10 || (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
        (octets[0] === 192 && octets[1] === 168)) return {
      scope: 'PRIVATE_OR_LINK_LOCAL',
      address_classification: 'PRIVATE_ADDRESS_RFC1918',
      rfc_reference: 'RFC 1918 Section 3',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'NOT_APPLICABLE',
    };
    // RFC 3927 Link-Local
    if (octets[0] === 169 && octets[1] === 254) return {
      scope: 'PRIVATE_OR_LINK_LOCAL',
      address_classification: 'LINK_LOCAL_RFC3927',
      rfc_reference: 'RFC 3927',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'NOT_APPLICABLE',
    };
    // RFC 6598 Shared Carrier-Grade NAT
    if (octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127) return {
      scope: 'PRIVATE_OR_LINK_LOCAL',
      address_classification: 'SHARED_CARRIER_NAT_RFC6598',
      rfc_reference: 'RFC 6598',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'NOT_APPLICABLE',
    };

    return {
      scope: 'PUBLIC_ROUTABLE',
      address_classification: 'PUBLIC_INTERNET_IPV4',
      rfc_reference: null,
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'UNCONFIRMED',
    };
  }

  if (isIP(host) === 6) {
    if (host === '::1' || /^::ffff:127\./.test(host)) return {
      scope: 'LOOPBACK',
      address_classification: 'LOOPBACK_IPV6',
      rfc_reference: 'RFC 4291 Section 2.5.3',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'NOT_APPLICABLE',
    };
    if (/^(fc|fd|fe[89ab])/.test(host)) return {
      scope: 'PRIVATE_OR_LINK_LOCAL',
      address_classification: 'UNIQUE_LOCAL_OR_LINK_LOCAL_IPV6',
      rfc_reference: 'RFC 4193',
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'NOT_APPLICABLE',
    };
    return {
      scope: 'PUBLIC_ROUTABLE',
      address_classification: 'PUBLIC_INTERNET_IPV6',
      rfc_reference: null,
      threat_intelligence_status: 'NOT_QUERIED',
      malicious_attribution: 'UNCONFIRMED',
    };
  }

  return {
    scope: 'HOSTNAME_UNRESOLVED',
    address_classification: 'UNRESOLVED_DNS_HOSTNAME',
    rfc_reference: null,
    threat_intelligence_status: 'NOT_QUERIED',
    malicious_attribution: 'UNCONFIRMED',
  };
}

export function destinationScope(value: string | null): string {
  return classifyDestination(value).scope;
}

function processAttribution(event: JsonRecord, identity: JsonRecord, hostIdentity: JsonRecord, source: JsonRecord): string | null {
  const host = asText(hostIdentity.host_id || hostIdentity.hostId || identity.host_id || source.host_id);
  const boot = asText(hostIdentity.boot_id || hostIdentity.bootId || identity.boot_id || source.boot_id);
  const exec = asText(identity.exec_id || identity.execId);
  const pid = safeInteger(identity.pid);
  const start = asText(identity.process_start_time || identity.processStartTime || identity.start_time || identity.startTime);
  if (host && boot && exec && pid !== null) return `${host}\0${boot}\0exec\0${exec}\0pid\0${pid}`;
  if (host && boot && exec) return `${host}\0${boot}\0exec\0${exec}`;
  if (host && boot && pid !== null && start) return `${host}\0${boot}\0pid\0${pid}\0${start}`;
  return null;
}

function hostBootKey(observation: RuntimeObservation, source: JsonRecord): string | null {
  const host = asText(observation.hostIdentity.host_id || observation.hostIdentity.hostId || observation.identity.host_id || source.host_id);
  const boot = asText(observation.hostIdentity.boot_id || observation.hostIdentity.bootId || observation.identity.boot_id || source.boot_id);
  return host && boot ? `${host}\0${boot}` : null;
}

export type ProcessRelationType = 
  | 'SAME_PROCESS'
  | 'DIRECT_PARENT_CHILD'
  | 'PROCESS_IDENTITY_CONFLICT'
  | 'TEMPORAL_ASSOCIATION_ONLY'
  | 'DISTINCT_HOST_OR_BOOT';

export interface ProcessRelationResult {
  relation: ProcessRelationType;
  basis: string;
  statement: string;
  sameProcess: boolean;
  directParentChild: boolean;
  identityConflict: boolean;
  parentExecId: string | null;
  process_instance_identifier_type: 'TETRAGON_PROCESS_INSTANCE_IDENTIFIER';
}

export function evaluateProcessRelation(
  file: RuntimeObservation,
  network: RuntimeObservation,
  source: JsonRecord
): ProcessRelationResult {
  const fileHostBoot = hostBootKey(file, source);
  const netHostBoot = hostBootKey(network, source);
  if (!fileHostBoot || fileHostBoot !== netHostBoot) {
    return {
      relation: 'DISTINCT_HOST_OR_BOOT',
      basis: 'DISTINCT_HOST_OR_BOOT_IDENTITIES',
      statement: 'Events occurred on different hosts or boots; no local causal sequence can be established.',
      sameProcess: false,
      directParentChild: false,
      identityConflict: false,
      parentExecId: null,
      process_instance_identifier_type: 'TETRAGON_PROCESS_INSTANCE_IDENTIFIER',
    };
  }

  // Tetragon v1.8.0 mapping: Process.pid is host namespace PID; Container.pid is container namespace PID
  const pidFile = safeInteger(file.identity.host_pid ?? file.identity.pid);
  const pidNet = safeInteger(network.identity.host_pid ?? network.identity.pid);
  const containerPidFile = safeInteger(file.identity.container_pid ?? file.identity.containerPid);
  const containerPidNet = safeInteger(network.identity.container_pid ?? network.identity.containerPid);
  const pidNsFile = asText(file.identity.pid_namespace_id ?? file.identity.pid_ns ?? file.identity.pidNamespace);
  const pidNsNet = asText(network.identity.pid_namespace_id ?? network.identity.pid_ns ?? network.identity.pidNamespace);

  const execFile = asText(file.identity.exec_id || file.identity.execId);
  const execNet = asText(network.identity.exec_id || network.identity.execId);
  const parentExecFile = asText(file.identity.parent_exec_id || file.identity.parentExecId);
  const parentExecNet = asText(network.identity.parent_exec_id || network.identity.parentExecId);
  const ppidFile = safeInteger(file.identity.ppid);
  const ppidNet = safeInteger(network.identity.ppid);

  // Direct parent-child linkage via verified parent_exec_id (Tetragon Process.parent_exec_id)
  const directParent = Boolean((parentExecFile && parentExecFile === execNet) || (parentExecNet && parentExecNet === execFile));
  if (directParent) {
    const parentId = (parentExecFile && parentExecFile === execNet) ? parentExecFile : parentExecNet;
    return {
      relation: 'DIRECT_PARENT_CHILD',
      basis: 'DIRECT_PARENT_EXEC_ID_AND_HOST_BOOT_AND_SOURCE_TIMESTAMP_ORDER',
      statement: `Genealogical lineage confirmed by exact parent_exec_id (${parentId}) on the same host boot. Demonstrates parent-child relationship; causal transfer between specific payloads requires dataflow verification.`,
      sameProcess: false,
      directParentChild: true,
      identityConflict: false,
      parentExecId: parentId,
      process_instance_identifier_type: 'TETRAGON_PROCESS_INSTANCE_IDENTIFIER',
    };
  }

  // Conflict: Identical exec_id across distinct host PIDs without kernel explanation
  if (execFile && execNet && execFile === execNet && pidFile !== null && pidNet !== null && pidFile !== pidNet) {
    return {
      relation: 'PROCESS_IDENTITY_CONFLICT',
      basis: 'CONFLICTING_PIDS_SHARING_SAME_EXEC_ID',
      statement: `Process identity conflict: events share exec_id "${execFile}" on the same host boot, but report conflicting host PIDs (PID ${pidFile} vs PID ${pidNet}). In operating systems, an active execution instance cannot change PID. A causal same-process sequence cannot be demonstrated from contradictory process records.`,
      sameProcess: false,
      directParentChild: false,
      identityConflict: true,
      parentExecId: null,
      process_instance_identifier_type: 'TETRAGON_PROCESS_INSTANCE_IDENTIFIER',
    };
  }

  // Same PID evaluation: In Linux, PID stability is tied to host PID, exec_id, and start time; PPID stability is not required (reparenting)
  if (pidFile !== null && pidNet !== null && pidFile === pidNet) {
    if (execFile && execNet && execFile !== execNet) {
      return {
        relation: 'PROCESS_IDENTITY_CONFLICT',
        basis: 'CONFLICTING_EXEC_IDS_SHARING_SAME_PID',
        statement: `Process identity conflict: events share PID ${pidFile} but report conflicting exec_ids ("${execFile}" vs "${execNet}").`,
        sameProcess: false,
        directParentChild: false,
        identityConflict: true,
        parentExecId: null,
        process_instance_identifier_type: 'TETRAGON_PROCESS_INSTANCE_IDENTIFIER',
      };
    }
    const reparentNote = ppidFile !== null && ppidNet !== null && ppidFile !== ppidNet
      ? ` Note: Parent PID shifted from ${ppidFile} to ${ppidNet} (reparenting or subreaper context; process identity remains intact).`
      : '';
    const containerNote = containerPidFile !== null && containerPidNet !== null
      ? ` (Container PID ${containerPidFile}${pidNsFile ? `, namespace ${pidNsFile}` : ''})`
      : '';
    return {
      relation: 'SAME_PROCESS',
      basis: 'SAME_HOST_BOOT_PROCESS_IDENTITY_AND_SOURCE_TIMESTAMP_ORDER',
      statement: `Events attributed to the same execution actor (Host PID ${pidFile}, exec ${execFile || 'unspecified'})${containerNote}.${reparentNote} Demonstrates common execution actor; causal connection of specific actions is not established without dataflow evidence.`,
      sameProcess: true,
      directParentChild: false,
      identityConflict: false,
      parentExecId: null,
      process_instance_identifier_type: 'TETRAGON_PROCESS_INSTANCE_IDENTIFIER',
    };
  }

  // Different PIDs without parent_exec_id linkage
  return {
    relation: 'TEMPORAL_ASSOCIATION_ONLY',
    basis: 'TEMPORAL_COINCIDENCE_SAME_HOST_WITHOUT_PROVEN_LINEAGE',
    statement: `Events report distinct PIDs (PID ${pidFile ?? 'unknown'} vs PID ${pidNet ?? 'unknown'}) without verified parent_exec_id linkage. This represents a temporal association, not a demonstrated causal sequence.`,
    sameProcess: false,
    directParentChild: false,
    identityConflict: false,
    parentExecId: null,
    process_instance_identifier_type: 'TETRAGON_PROCESS_INSTANCE_IDENTIFIER',
  };
}

function isDirectParentChild(file: RuntimeObservation, network: RuntimeObservation, source: JsonRecord): boolean {
  return evaluateProcessRelation(file, network, source).directParentChild;
}

function evidenceRefs(observation: RuntimeObservation): EvidenceRef {
  return {
    evidence_record_hashes: observation.hash ? [observation.hash] : [],
    source_event_keys: observation.key ? [observation.key] : [],
  };
}

function isSensitivePath(value: string | null): boolean {
  if (!value) return false;
  const normalized = value.replace(/^\/proc\/(?:self|thread-self|\d+)\/root(?=\/|$)/, '');
  return normalized === '/etc/shadow' || normalized.startsWith('/etc/shadow/') ||
    normalized === '/etc/sudoers' || normalized.startsWith('/etc/sudoers/') ||
    normalized.includes('/.ssh/') || normalized.includes('/.aws/') || normalized.endsWith('/.env') ||
    normalized.includes('/credentials') || normalized.startsWith('/proc/kcore');
}

function isShadowOrPasswdPath(value: string | null): boolean {
  if (!value) return false;
  const normalized = value.replace(/^\/proc\/(?:self|thread-self|\d+)\/root(?=\/|$)/, '');
  return normalized === '/etc/shadow' || normalized === '/etc/passwd';
}

function isPrivateKeyPath(value: string | null): boolean {
  if (!value) return false;
  return /\.ssh\/(id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys)/.test(value) ||
    /\.pem$/.test(value) || /\.key$/.test(value);
}

function isContainerEscapePath(value: string | null): boolean {
  if (!value) return false;
  return /^\/proc\/[1-9]\d*\/root\//.test(value);
}

function isCapabilityRelated(payload: JsonRecord): { capability: string | null } {
  const cap = boundedText(payload.capability_name || payload.capability, 128);
  return { capability: cap };
}

function techniqueForInterpreter(binary: string | null): { id: string; name: string; reason: string; reference: string } | null {
  if (!binary) return null;
  const name = binary.split('/').pop()?.toLowerCase() || '';
  if (/^python(?:\d+(?:\.\d+)*)?$/.test(name)) {
    return { id: 'T1059.006', name: 'Command and Scripting Interpreter: Python', reason: 'Runtime attributed this event to a Python interpreter. Interpreter use is a technique candidate, not proof of malicious intent.' , reference: 'https://attack.mitre.org/techniques/T1059/006/' };
  }
  if (['sh', 'bash', 'dash', 'zsh'].includes(name)) {
    return { id: 'T1059.004', name: 'Command and Scripting Interpreter: Unix Shell', reason: 'Runtime attributed this event to a Unix shell. Shell use is a technique candidate, not proof of malicious intent.', reference: 'https://attack.mitre.org/techniques/T1059/004/' };
  }
  return null;
}

export interface RuntimeIncidentForAnalysis {
  id: string;
  client_incident_id: string;
  rule_id: string;
  severity: string;
  containment_level: string;
  containment_status: string;
  evidence_record_hash: string | null;
  sanitized_envelope: unknown;
}

export function analyzeRuntimeIncident(incident: RuntimeIncidentForAnalysis) {
  const envelope = record(incident.sanitized_envelope);
  const source = record(envelope.source);
  const decision = record(envelope.decision);
  const containment = record(envelope.containment);
  const allItems = list(envelope.observations);
  const observations: RuntimeObservation[] = allItems.slice(0, MAX_ANALYZED_OBSERVATIONS).map(item => {
    const event = record(item.event);
    const identity = record(event.process_identity || event.processIdentity);
    const hostIdentity = record(event.host_identity || event.hostIdentity);
    const payload = record(event.payload || event.data);
    const execution = record(item.execution_context);
    const eventType = boundedText(event.event_type || event.eventType, 64)?.toUpperCase() || 'UNKNOWN_EVENT';
    const key = asText(event.source_event_key || event.sourceEventKey);
    const hash = asText(record(item.ledger_proof).record_hash) || asText(item.record_hash);
    const binary = boundedText(identity.executable_path || identity.binary_path || payload.binary_path || payload.binary, 256);
    return {
      item, event, proof: record(item.ledger_proof), payload, identity, hostIdentity, eventType, key, hash,
      timestamp: eventTimestamp(event),
      processKey: processAttribution(event, identity, hostIdentity, source),
      binary,
      command: boundedText(execution.command_display, 512),
    };
  });

  const facts: Array<{ statement: string; evidence_record_hashes: string[]; source_event_keys: string[]; basis: string; technical_details?: JsonRecord }> = [];
  const timeline = observations.map((observation, index) => {
    const { eventType, payload, identity, binary, command, timestamp } = observation;
    const path = boundedText(payload.path || payload.file_path || payload.filename, 64);
    const host = boundedText(payload.destination_ip || payload.destination_host || payload.destination_address || payload.host, 256);
    const port = safeInteger(payload.destination_port ?? payload.port);
    const pid = safeInteger(identity.pid);
    const execId = boundedText(identity.exec_id || identity.execId, 256);
    const timestamps = record(observation.event.timestamps);
    const sourceMs = timestampMs(timestamp);
    const runtimeIngestMs = timestampMs(asText(timestamps.ingest_timestamp));
    const runtimeIngestDelayMs = sourceMs !== null && runtimeIngestMs !== null
      ? Math.round(runtimeIngestMs - sourceMs) : null;
    const refs = evidenceRefs(observation);
    let description: string;

    if (eventType === 'PROCESS_EXEC') {
      const processName = binary || boundedText(payload.binary || payload.executable_path, 512);
      description = `Process execution reported${processName ? `: ${processName}` : ''}${pid !== null ? ` (PID ${pid})` : ''}.`;
      if (command) description += ` Captured command: ${command}`;
      facts.push({
        statement: description,
        ...refs,
        basis: 'AGENT_REPORTED_EVENT',
        technical_details: { event_type: eventType, binary: processName, pid, exec_id: execId, command_display: command },
      });
    } else if (eventType === 'FILE_OPEN_ATTEMPT') {
      description = `File-open attempt reported${path ? `: ${path}` : ''}; successful open and file read are not established.`;
      facts.push({ statement: description, ...refs, basis: 'AGENT_REPORTED_EVENT', technical_details: { event_type: eventType, path, pid, exec_id: execId } });
    } else if (eventType === 'FILE_OPEN_RESULT') {
      const returnCode = safeInteger(payload.return_code);
      description = returnCode !== null && returnCode >= 0
        ? `Successful file-open result reported${path ? `: ${path}` : ''}; reading the contents is not established.`
        : `File-open result reported${path ? `: ${path}` : ''}; raw return code ${returnCode === null ? 'not supplied' : returnCode}.`;
      facts.push({ statement: description, ...refs, basis: 'AGENT_REPORTED_EVENT', technical_details: { event_type: eventType, path, return_code: returnCode, pid, exec_id: execId } });
    } else if (eventType === 'FILE_READ') {
      const bytes = safeInteger(payload.return_code ?? payload.bytes_read ?? payload.count);
      description = bytes !== null && bytes > 0
        ? `File-read operation reported ${bytes} bytes${path ? ` from ${path}` : ''}; the contents and any later transfer are not established.`
        : `File-read activity reported${path ? ` for ${path}` : ''}; bytes read are not established.`;
      facts.push({ statement: description, ...refs, basis: 'AGENT_REPORTED_EVENT', technical_details: { event_type: eventType, path, bytes_read: bytes, pid, exec_id: execId } });
    } else if (eventType.startsWith('NETWORK_CONNECT')) {
      const destClass = classifyDestination(host);
      const scopeNote = destClass.scope === 'LOOPBACK'
        ? ' The reported destination is loopback/local; this event does not establish external communication.'
        : destClass.scope === 'DOCUMENTATION_BENCHMARK'
          ? ` Destination ${host} belongs to ${destClass.address_classification} (${destClass.rfc_reference}); this represents a simulated documentation benchmark, not an active C2 channel.`
          : '';
      description = `Network connection ${eventType.endsWith('ATTEMPT') ? 'attempt' : 'event'} reported${host ? ` to ${host}${port !== null ? `:${port}` : ''}` : ''}; connection success and data transfer are not established.${scopeNote}`;
      facts.push({ statement: description, ...refs, basis: 'AGENT_REPORTED_EVENT', technical_details: { event_type: eventType, destination: host, destination_scope: destClass.scope, address_classification: destClass.address_classification, port, pid, exec_id: execId, connection_success_established: eventType === 'NETWORK_CONNECT_RESULT' ? safeInteger(payload.return_code) === 0 : false, remote_data_receipt_established: false } });
    } else if (eventType === 'NETWORK_SEND_ATTEMPT') {
      const destClass = classifyDestination(host);
      const scopeNote = destClass.scope === 'LOOPBACK' ? ' The reported destination is loopback/local.' : '';
      description = `Network-send attempt reported${host ? ` to ${host}${port !== null ? `:${port}` : ''}` : ''}; local acceptance and remote receipt are not established.${scopeNote}`;
      facts.push({ statement: description, ...refs, basis: 'AGENT_REPORTED_EVENT', technical_details: { event_type: eventType, destination: host, destination_scope: destClass.scope, port, pid, exec_id: execId, local_send_accepted: false, remote_data_receipt_established: false } });
    } else if (eventType === 'NETWORK_SEND_RESULT') {
      const accepted = safeInteger(payload.return_code ?? payload.bytes_accepted_by_kernel);
      description = accepted !== null && accepted > 0
        ? `Runtime reports the local network stack accepted ${accepted} bytes${host ? ` for ${host}${port !== null ? `:${port}` : ''}` : ''}; remote receipt is not established.`
        : `Network-send result reported${host ? ` for ${host}` : ''}; no positive accepted-byte count is established.`;
      facts.push({ statement: description, ...refs, basis: 'AGENT_REPORTED_EVENT', technical_details: { event_type: eventType, bytes_accepted: accepted, destination: host, port, pid, exec_id: execId } });
    } else if (eventType === 'CAPABILITY_CHECK') {
      description = `Capability authorization check reported${boundedText(payload.capability_name || payload.capability, 128) ? ` for ${boundedText(payload.capability_name || payload.capability, 128)}` : ''}; this does not establish a capability change.`;
      facts.push({ statement: description, ...refs, basis: 'AGENT_REPORTED_EVENT', technical_details: { event_type: eventType, pid, exec_id: execId } });
    } else {
      description = `Runtime event ${eventType} reported${pid !== null ? ` for PID ${pid}` : ''}.`;
      facts.push({ statement: description, ...refs, basis: 'AGENT_REPORTED_EVENT', technical_details: { event_type: eventType, pid, exec_id: execId } });
    }

    return {
      index,
      sequence: safeInteger(observation.item.sequence),
      event_type: eventType,
      source_timestamp: timestamp,
      runtime_ingest_timestamp: asText(timestamps.ingest_timestamp),
      source_to_runtime_ingest_ms: runtimeIngestDelayMs !== null && runtimeIngestDelayMs >= 0 ? runtimeIngestDelayMs : null,
      process: { pid, exec_id: execId, executable_path: binary },
      description,
      evidence_record_hash: observation.hash,
      source_event_key: observation.key,
    };
  });

  const rationale = boundedText(decision.rationale, 1024);
  if (rationale) facts.unshift({
    statement: `Runtime's own detection rationale: ${rationale}`,
    evidence_record_hashes: [],
    source_event_keys: [],
    basis: 'RUNTIME_DECISION_CLAIM',
  });

  const correlations: Array<JsonRecord> = [];
  const seenCorrelations = new Set<string>();
  const correlationWindowMs = safeInteger(decision.correlation_window_ms) ?? safeInteger(envelope.correlation_window_ms) ?? 60_000;
  for (const file of observations.filter(item => item.eventType.startsWith('FILE_'))) {
    const filePath = boundedText(file.payload.path || file.payload.file_path || file.payload.filename, 192);
    if (!isSensitivePath(filePath)) continue;
    const fileTime = timestampMs(file.timestamp);
    const fileSeq = safeInteger(file.item.sequence);
    const network = observations.find(item => {
      if (!item.eventType.startsWith('NETWORK_')) return false;
      const netTime = timestampMs(item.timestamp);
      const netSeq = safeInteger(item.item.sequence);
      const isOrdered = fileTime !== null && netTime !== null
        ? (fileTime < netTime && netTime - fileTime <= correlationWindowMs)
        : (fileSeq !== null && netSeq !== null ? fileSeq < netSeq : observations.indexOf(file) < observations.indexOf(item));
      if (!isOrdered) return false;
      const rel = evaluateProcessRelation(file, item, source);
      return rel.relation !== 'DISTINCT_HOST_OR_BOOT';
    });
    if (!network) continue;
    const networkTime = timestampMs(network.timestamp);
    const rel = evaluateProcessRelation(file, network, source);
    const correlationKey = `${file.key || file.hash || observations.indexOf(file)}\0${network.key || network.hash || observations.indexOf(network)}`;
    if (seenCorrelations.has(correlationKey)) continue;
    seenCorrelations.add(correlationKey);
    const host = boundedText(network.payload.destination_ip || network.payload.destination_host || network.payload.destination_address || network.payload.host, 256);
    const port = safeInteger(network.payload.destination_port ?? network.payload.port);
    const destClass = classifyDestination(host);
    const networkIsAttempt = network.eventType.endsWith('ATTEMPT') || network.eventType === 'NETWORK_CONNECT';
    const deltaMs = fileTime !== null && networkTime !== null ? Math.round(networkTime - fileTime) : null;

    let correlationLabel: string;
    let correlationStatement: string;
    if (rel.identityConflict) {
      correlationLabel = 'PROCESS_IDENTITY_CONFLICT_UNPROVEN_SEQUENCE';
      correlationStatement = `Runtime-reported ${file.eventType.toLowerCase()} for ${filePath} and ${network.eventType.toLowerCase()}${host ? ` to ${host}${port !== null ? `:${port}` : ''}` : ''} occurred ${deltaMs !== null ? `${deltaMs} ms apart` : 'in close temporal order'}, but report conflicting process identities: ${rel.statement} A causal sequence cannot be attributed.`;
    } else if (rel.relation === 'DIRECT_PARENT_CHILD') {
      correlationLabel = 'SENSITIVE_FILE_CHILD_THEN_NETWORK_PARENT';
      correlationStatement = `Runtime-reported ${file.eventType.toLowerCase()} for ${filePath} in one process preceded ${network.eventType.toLowerCase()}${host ? ` to ${host}${port !== null ? `:${port}` : ''}` : ''} in its directly related parent or child process, linked by exact parent_exec_id ${rel.parentExecId} on the same host boot${deltaMs !== null ? ` (${deltaMs} ms apart)` : ''}. This supports investigation of a causal sequence; it does not prove file contents were read or transferred.`;
    } else if (rel.relation === 'SAME_PROCESS') {
      correlationLabel = 'SENSITIVE_FILE_THEN_NETWORK_ACTIVITY_SAME_PROCESS';
      correlationStatement = `Runtime-reported ${file.eventType.toLowerCase()} for ${filePath} preceded ${network.eventType.toLowerCase()}${host ? ` to ${host}${port !== null ? `:${port}` : ''}` : ''} in the same host/boot/process identity${deltaMs !== null ? ` (${deltaMs} ms apart)` : ''}. This supports investigation of a sequence; it does not prove file contents were read or transferred: ${rel.statement}`;
    } else {
      correlationLabel = 'TEMPORAL_ASSOCIATION_WITHOUT_LINEAGE';
      correlationStatement = `Runtime-reported ${file.eventType.toLowerCase()} for ${filePath} preceded ${network.eventType.toLowerCase()}${host ? ` to ${host}${port !== null ? `:${port}` : ''}` : ''}${deltaMs !== null ? ` (${deltaMs} ms apart)` : ''} under distinct PIDs without verified parent_exec_id linkage: ${rel.statement}`;
    }

    correlations.push({
      label: correlationLabel,
      statement: correlationStatement,
      process_statement: rel.statement,
      basis: rel.basis,
      attribution_scope: rel.relation,
      process_relation: rel.relation,
      file_process: { pid: safeInteger(file.identity.pid), exec_id: asText(file.identity.exec_id || file.identity.execId), ppid: safeInteger(file.identity.ppid), executable_path: file.binary },
      network_process: { pid: safeInteger(network.identity.pid), exec_id: asText(network.identity.exec_id || network.identity.execId), ppid: safeInteger(network.identity.ppid), executable_path: network.binary },
      parent_exec_id: rel.parentExecId,
      source_event_keys: [file.key, network.key].filter(Boolean),
      evidence_record_hashes: [file.hash, network.hash].filter(Boolean),
      file_event_type: file.eventType,
      network_event_type: network.eventType,
      destination: host,
      destination_port: port,
      destination_scope: destClass.scope,
      address_classification: destClass.address_classification,
      rfc_reference: destClass.rfc_reference,
      threat_intelligence_status: destClass.threat_intelligence_status,
      malicious_attribution: destClass.malicious_attribution,
      external_communication_established: false,
      data_exfiltration_established: false,
      local_send_accepted: !networkIsAttempt && network.eventType === 'NETWORK_SEND_RESULT' && (safeInteger(network.payload.return_code ?? network.payload.bytes_accepted_by_kernel) || 0) > 0,
    });
  }

  const techniques: Array<JsonRecord> = [];
  const seenTechniques = new Set<string>();

  // --- T1059: Command and Scripting Interpreter (PROCESS_EXEC with recognized interpreter) ---
  for (const observation of observations) {
    if (observation.eventType !== 'PROCESS_EXEC') continue;
    const interpreter = techniqueForInterpreter(observation.binary || boundedText(observation.payload.binary || observation.payload.executable_path, 512));
    if (!interpreter || seenTechniques.has(interpreter.id)) continue;
    seenTechniques.add(interpreter.id);
    techniques.push({
      technique_id: interpreter.id,
      technique: interpreter.name,
      status: 'BEHAVIORAL_CANDIDATE',
      confidence: 'LOW',
      required_evidence: 'Execution of a command or scripting interpreter with adversarial command payload.',
      observed_supporting_evidence: `Runtime attributed execution to ${interpreter.name}.`,
      missing_or_contradictory_evidence: 'Malicious intent or payload is not established by binary invocation alone.',
      rationale: `${interpreter.reason}${observation.eventType === 'PROCESS_EXEC' ? '' : ` The attached ${observation.eventType} record identifies the executable; a PROCESS_EXEC record was not attached.`}`,
      reference_url: interpreter.reference,
      source_event_keys: observation.key ? [observation.key] : [],
      evidence_record_hashes: observation.hash ? [observation.hash] : [],
      validation_required: true,
    });
  }

  // --- T1003.008: /etc/shadow or /etc/passwd access ---
  for (const observation of observations) {
    if (observation.eventType !== 'FILE_OPEN_ATTEMPT' && observation.eventType !== 'FILE_READ') continue;
    const path = boundedText(observation.payload.path || observation.payload.file_path || observation.payload.filename, 1024);
    if (!isShadowOrPasswdPath(path)) continue;
    if (seenTechniques.has('T1003.008')) continue;
    seenTechniques.add('T1003.008');
    const verb = observation.eventType === 'FILE_READ' ? 'read operation on' : 'open attempt against';
    techniques.push({
      technique_id: 'T1003.008',
      technique: 'OS Credential Dumping: /etc/passwd and /etc/shadow',
      status: 'BEHAVIORAL_CANDIDATE',
      confidence: 'LOW',
      required_evidence: 'Successful extraction or dumping of credential hashes or password secrets from /etc/shadow.',
      observed_supporting_evidence: `File ${verb} ${boundedText(path, 192)} targeting /etc/shadow.`,
      missing_or_contradictory_evidence: 'File read byte count and contents uncaptured; successful credential extraction is not demonstrated.',
      rationale: `A file ${verb} ${boundedText(path, 192)} is consistent with behavior described by this technique. ${observation.eventType === 'FILE_READ' ? 'A read event was reported; successful credential extraction is not established.' : 'This record does not establish successful file access, credential dumping, or adversary intent.'}`,
      reference_url: 'https://attack.mitre.org/techniques/T1003/008/',
      source_event_keys: observation.key ? [observation.key] : [],
      evidence_record_hashes: observation.hash ? [observation.hash] : [],
      validation_required: true,
    });
  }

  // --- T1552.004: Unsecured Credentials: Private Keys ---
  for (const observation of observations) {
    if (observation.eventType !== 'FILE_OPEN_ATTEMPT' && observation.eventType !== 'FILE_READ') continue;
    const path = boundedText(observation.payload.path || observation.payload.file_path || observation.payload.filename, 1024);
    if (!isPrivateKeyPath(path)) continue;
    if (seenTechniques.has('T1552.004')) continue;
    seenTechniques.add('T1552.004');
    const verb = observation.eventType === 'FILE_READ' ? 'read of' : 'open attempt on';
    techniques.push({
      technique_id: 'T1552.004',
      technique: 'Unsecured Credentials: Private Keys',
      status: 'BEHAVIORAL_CANDIDATE',
      confidence: 'LOW',
      required_evidence: 'Successful collection, staging, or use of private cryptographic keys (.ssh/id_rsa).',
      observed_supporting_evidence: `File ${verb} ${boundedText(path, 192)} targeting private key material.`,
      missing_or_contradictory_evidence: 'Private key contents and any subsequent authentication usage were not captured.',
      rationale: `A file ${verb} ${boundedText(path, 192)} is consistent with harvesting private authentication keys. ${observation.eventType === 'FILE_READ' ? 'A read event was reported; the file contents and any subsequent use of the key are not established.' : 'A successful read is not established.'}`,
      reference_url: 'https://attack.mitre.org/techniques/T1552/004/',
      source_event_keys: observation.key ? [observation.key] : [],
      evidence_record_hashes: observation.hash ? [observation.hash] : [],
      validation_required: true,
    });
  }

  // --- T1611: Escape to Host (INVESTIGATION_HYPOTHESIS only) ---
  for (const observation of observations) {
    if (observation.eventType !== 'FILE_OPEN_ATTEMPT' && observation.eventType !== 'FILE_READ') continue;
    const path = boundedText(observation.payload.path || observation.payload.file_path || observation.payload.filename, 1024);
    if (!isContainerEscapePath(path)) continue;
    if (seenTechniques.has('T1611')) continue;
    seenTechniques.add('T1611');
    techniques.push({
      technique_id: 'T1611',
      technique: 'Escape to Host',
      status: 'INVESTIGATION_HYPOTHESIS',
      confidence: 'LOW',
      required_evidence: 'Container namespace isolation metrics (pid_ns, mnt_ns), cgroup boundary enforcement, and demonstrated unauthorized host execution or resource modification.',
      observed_supporting_evidence: `File path "${boundedText(path, 192)}" traverses /proc/1/root, referencing the host filesystem root via init procfs.`,
      missing_or_contradictory_evidence: 'No container boundary telemetry, workload mount table, or host breakout effect was supplied. A path string referencing /proc/1/root does not prove an active container escape.',
      rationale: 'Traversing /proc/1/root indicates host procfs visibility, but without container namespace isolation metrics or proof of host-level breakout, T1611 is retained solely as an investigation hypothesis for manual validation.',
      reference_url: 'https://attack.mitre.org/techniques/T1611/',
      source_event_keys: observation.key ? [observation.key] : [],
      evidence_record_hashes: observation.hash ? [observation.hash] : [],
      validation_required: true,
    });
  }

  // --- T1005: Data from Local System ---
  for (const observation of observations) {
    if (observation.eventType !== 'FILE_READ') continue;
    const path = boundedText(observation.payload.path || observation.payload.file_path || observation.payload.filename, 1024);
    if (!isSensitivePath(path) || seenTechniques.has('T1005')) continue;
    seenTechniques.add('T1005');
    const bytesRead = safeInteger(observation.payload.return_code ?? observation.payload.bytes_read ?? observation.payload.count);
    techniques.push({
      technique_id: 'T1005',
      technique: 'Data from Local System',
      status: 'BEHAVIORAL_CANDIDATE',
      confidence: 'LOW',
      required_evidence: 'Demonstrated collection of data from the local host system.',
      observed_supporting_evidence: `FILE_READ event targeting sensitive path (${boundedText(path, 192)}).`,
      missing_or_contradictory_evidence: 'Positive read byte count and content verification are unconfirmed.',
      rationale: `A FILE_READ event targeting a sensitive local path (${boundedText(path, 192)}) is a collection-related behavioral candidate. ${bytesRead !== null && bytesRead > 0 ? `${bytesRead} bytes were reported read.` : 'The byte count was not supplied; the extent of access is undetermined.'} Successful collection and any later transfer are not established.`,
      reference_url: 'https://attack.mitre.org/techniques/T1005/',
      source_event_keys: observation.key ? [observation.key] : [],
      evidence_record_hashes: observation.hash ? [observation.hash] : [],
      validation_required: true,
    });
  }

  // --- T1548: Abuse Elevation Control Mechanism ---
  for (const observation of observations) {
    if (observation.eventType !== 'CAPABILITY_CHECK') continue;
    if (seenTechniques.has('T1548')) continue;
    seenTechniques.add('T1548');
    const { capability } = isCapabilityRelated(observation.payload);
    techniques.push({
      technique_id: 'T1548',
      technique: 'Abuse Elevation Control Mechanism',
      status: 'BEHAVIORAL_CANDIDATE',
      confidence: 'LOW',
      required_evidence: 'Abuse of Linux capabilities or authorization mechanisms to elevate process privileges.',
      observed_supporting_evidence: `Capability authorization check${capability ? ` for ${capability}` : ''} was reported.`,
      missing_or_contradictory_evidence: 'A capability check is a query; no privilege elevation or capability grant was demonstrated.',
      rationale: `A capability authorization check${capability ? ` for ${capability}` : ''} was reported. Checking capabilities is a prerequisite for privilege escalation techniques. This does not establish that any capability was changed or exploited.`,
      reference_url: 'https://attack.mitre.org/techniques/T1548/',
      source_event_keys: observation.key ? [observation.key] : [],
      evidence_record_hashes: observation.hash ? [observation.hash] : [],
      validation_required: true,
    });
  }

  // --- T1071: Application Layer Protocol ---
  const hasShellExec = observations.some(o => o.eventType === 'PROCESS_EXEC' && techniqueForInterpreter(o.binary || boundedText(o.payload.binary || o.payload.executable_path, 512)) !== null);
  const hasNetworkConnect = observations.some(o => o.eventType.startsWith('NETWORK_CONNECT'));
  if (hasShellExec && hasNetworkConnect && !seenTechniques.has('T1071')) {
    seenTechniques.add('T1071');
    const netObs = observations.find(o => o.eventType.startsWith('NETWORK_CONNECT'));
    const host = netObs ? boundedText(netObs.payload.destination_ip || netObs.payload.destination_host || netObs.payload.host, 256) : null;
    const port = netObs ? safeInteger(netObs.payload.destination_port ?? netObs.payload.port) : null;
    const dest = classifyDestination(host);
    const isBench = dest.scope === 'DOCUMENTATION_BENCHMARK';
    techniques.push({
      technique_id: 'T1071',
      technique: 'Application Layer Protocol',
      status: 'BEHAVIORAL_CANDIDATE',
      confidence: 'LOW',
      required_evidence: 'Bidirectional application-layer protocol communication with an external command-and-control server.',
      observed_supporting_evidence: `Shell/interpreter execution followed by network connection attempt to ${host ? `${host}${port !== null ? `:${port}` : ''}` : 'remote peer'}.`,
      missing_or_contradictory_evidence: isBench
        ? `Target ${host} belongs to ${dest.address_classification} (${dest.rfc_reference}); this is a documentation/benchmark target, not a public adversary C2.`
        : 'Connection establishment and application payload delivery are not established.',
      rationale: isBench
        ? `Connection to documentation IP ${host} (${dest.rfc_reference}) reflects a simulated benchmark sequence rather than an active adversary C2 channel.`
        : `Network connection attempt following shell execution is consistent with command-and-control patterns. Connection outcome and protocol exchange are not established.`,
      reference_url: 'https://attack.mitre.org/techniques/T1071/',
      source_event_keys: netObs?.key ? [netObs.key] : [],
      evidence_record_hashes: netObs?.hash ? [netObs.hash] : [],
      validation_required: true,
    });
  }

  const eventTypes = [...new Set(observations.map(item => item.eventType))];
  const missingEvidence = observations.length === 0
    ? ['No source event records were attached; the Runtime rule and severity cannot be independently evaluated from this receipt.']
    : [
      ...(eventTypes.some(type => type.startsWith('FILE_')) && !eventTypes.includes('FILE_READ') && !eventTypes.includes('FILE_OPEN_RESULT') ? ['No successful file-open result or file-read record was supplied.'] : []),
      ...(eventTypes.some(type => type.startsWith('NETWORK_')) && !eventTypes.includes('NETWORK_SEND_RESULT') ? ['No network-send result or accepted-byte count was supplied.'] : []),
      ...(!eventTypes.some(type => type.startsWith('NETWORK_')) ? ['No network activity record was attached.'] : []),
      ...(!eventTypes.some(type => type.startsWith('FILE_')) ? ['No file activity record was attached.'] : []),
    ];
  const observabilityState = boundedText(decision.observability_state, 64)?.toUpperCase() || 'UNKNOWN';
  const hasIdentityConflict = correlations.some(item => item.attribution_scope === 'PROCESS_IDENTITY_CONFLICT');
  const hasProvenLineageOrSameProcess = correlations.some(item => item.attribution_scope === 'SAME_PROCESS' || item.attribution_scope === 'DIRECT_PARENT_CHILD');
  const isLab = classifySyntheticFixture(envelope).isSynthetic;

  const evidenceQuality = observations.length === 0 ? 'NO_EVENT_EVIDENCE' :
    (hasIdentityConflict ? 'TEMPORALLY_ASSOCIATED_IDENTITY_CONFLICT' :
      (observabilityState === 'DEGRADED' || observabilityState === 'UNKNOWN' ? 'LIMITED_COVERAGE' :
        (observations.length === 1 ? 'SINGLE_EVENT' : correlations.length ? 'CORRELATED_REPORTED_EVENTS' : 'MULTIPLE_UNCORRELATED_EVENTS')));
  
  const loopbackOnlyCorrelations = correlations.length > 0 && correlations.every(item =>
    item.destination_scope === 'LOOPBACK' || item.destination_scope === 'LOOPBACK_NAME_UNRESOLVED');

  const assessment = observations.length === 0 ? 'CLAIM_WITHOUT_EVENT_EVIDENCE' :
    (hasIdentityConflict ? 'TEMPORAL_SEQUENCE_WITH_IDENTITY_CONFLICT' :
      (loopbackOnlyCorrelations ? 'SUSPICIOUS_LOCAL_SEQUENCE_UNCONFIRMED' :
        (hasProvenLineageOrSameProcess ? 'SUSPICIOUS_SEQUENCE_UNCONFIRMED' :
          (correlations.length ? 'TEMPORAL_ASSOCIATION_UNCONFIRMED' : 'INSUFFICIENT_EVIDENCE_FOR_COMPROMISE'))));

  const assessmentLabel = observations.length === 0 ? 'Runtime claim without source-event evidence' :
    (hasIdentityConflict ? 'Events share execution identifiers but report conflicting PIDs; 0 causal relations validated' :
      (loopbackOnlyCorrelations ? 'Sensitive-file attempt followed by local loopback activity; outcome unconfirmed' :
        (hasProvenLineageOrSameProcess ? 'Correlated sensitive-file and network activity; outcome unconfirmed' :
          (correlations.length ? 'Temporal coincidence across different processes without proven parentage' : 'Insufficient evidence to establish compromise'))));

  const reportSummary = observations.length === 0
    ? `Runtime reported ${incident.rule_id} (${incident.severity}) but attached no source event records. Cloud cannot evaluate the triggering behavior from this receipt.`
    : hasIdentityConflict
      ? `Cloud identified ${correlations.length} candidate temporal pattern(s) across ${observations.length} analyzed event(s), but detected a PROCESS_IDENTITY_CONFLICT: events share an exec_id under conflicting host PIDs without demonstrated process lineage. In operating systems, an active execution instance cannot change PID. Zero causal relations are validated. A causal sequence cannot be attributed to a single process instance.`
      : loopbackOnlyCorrelations
        ? `Cloud correlated ${correlations.length} Runtime-reported sensitive-file and loopback sequence(s) across ${observations.length} analyzed event record(s). The attached evidence supports review of local activity, not external communication or exfiltration. A file-open attempt does not prove a successful open or read, and a connection attempt does not prove connection success or data transfer. Runtime's severity and rationale remain agent-reported.`
        : `Runtime reported ${incident.rule_id} (${incident.severity}) with ${allItems.length} source event record(s); Cloud analyzed ${observations.length}. ${hasProvenLineageOrSameProcess ? `${correlations.length} candidate time-ordered behavior sequence(s), attributed by process identity or direct parent lineage, warrant investigation. File access, remote delivery, and compromise remain unconfirmed unless their corresponding result evidence is attached.` : 'The attached records do not establish a proven causal sequence or compromise.'} Runtime's severity and rationale remain agent-reported.`;

  const sourceKeys = Array.isArray(source.event_keys)
    ? source.event_keys.filter((value): value is string => typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value)).slice(0, MAX_ANALYZED_OBSERVATIONS)
    : [];
  const evidenceInput = {
    incident_id: incident.client_incident_id,
    evidence_record_hash: incident.evidence_record_hash,
    observations: envelope.observations || [],
    runtime_decision: decision,
    containment,
  };
  const evidenceDigest = createHash('sha256').update(canonicalJson(evidenceInput)).digest('hex');
  const cloudIngest = record(envelope.cloud_ingest);
  const receivedAt = asText(cloudIngest.received_at);
  const receivedMs = receivedAt ? Date.parse(receivedAt) : NaN;
  const sourceTimes = observations.map(item => timestampMs(item.timestamp)).filter((value): value is number => value !== null).sort((a, b) => a - b);
  const firstSourceTime = sourceTimes[0];
  const lastSourceTime = sourceTimes[sourceTimes.length - 1];
  const firstToCloudMs = Number.isFinite(receivedMs) && firstSourceTime !== undefined ? Math.round(receivedMs - firstSourceTime) : null;
  const lastToCloudMs = Number.isFinite(receivedMs) && lastSourceTime !== undefined ? Math.round(receivedMs - lastSourceTime) : null;
  
  const clockSkewMs = firstToCloudMs !== null && firstToCloudMs < -500 ? Math.abs(firstToCloudMs) : null;
  const timing = {
    source_to_runtime_ingest_ms: timeline.map(item => item.source_to_runtime_ingest_ms),
    first_event_to_cloud_receipt_ms: firstToCloudMs !== null && firstToCloudMs >= 0 ? firstToCloudMs : null,
    last_event_to_cloud_receipt_ms: lastToCloudMs !== null && lastToCloudMs >= 0 ? lastToCloudMs : null,
    clock_comparison: firstToCloudMs === null
      ? 'UNAVAILABLE'
      : firstToCloudMs < -500
        ? 'CLOCK_ORDER_INVALID'
        : firstToCloudMs < 0 || (lastToCloudMs !== null && lastToCloudMs < 0)
          ? 'CLOCK_ORDERING_INVALID_OR_SKEWED'
          : 'REPORTED_SOURCE_CLOCK_VS_CLOUD_RECEIPT_CLOCK_UNVERIFIED',
    clock_skew_note: clockSkewMs !== null
      ? `Source timestamp is ahead of Cloud receipt timestamp by ${clockSkewMs} ms. End-to-end latency cannot be computed without synchronized time sources.`
      : null,
    sla_measurement: false,
  };

  const loopbackTargets = [...new Set(correlations.filter(item => item.destination_scope === 'LOOPBACK').map(item => {
    const destination = String(item.destination || '');
    const port = safeInteger(item.destination_port);
    return port !== null ? `${destination}:${port}` : destination;
  }).filter(Boolean))];
  const documentationTargets = [...new Set(correlations.filter(item => item.destination_scope === 'DOCUMENTATION_BENCHMARK').map(item => String(item.destination || '')).filter(Boolean))];
  const relevantPids = [...new Set(observations.map(item => safeInteger(item.identity.pid)).filter((value): value is number => value !== null && value > 0))];
  const hasPrivateKey = observations.some(o => isPrivateKeyPath(boundedText(o.payload.path || o.payload.file_path || o.payload.filename, 1024)));

  const operatorActions: JsonRecord[] = [];

  if (isLab || hasIdentityConflict) {
    operatorActions.push({
      id: 'validate_synthetic_fixture',
      priority: 'P1',
      mode: 'MANUAL_READ_ONLY',
      title: 'Validate synthetic benchmark fixture & field normalization',
      purpose: 'Review benchmark event generation and Tetragon field mappings (host_pid vs container_pid) rather than inspecting live volatile PIDs on test servers.',
      action_type: 'VALIDATE_SYNTHETIC_FIXTURE_AND_NORMALIZATION',
      command: null,
      caveat: 'Synthetic scenarios contain mocked or injected event data; live shell commands (ps, ss) do not apply to historical fixture anomalies.',
    });
    if (documentationTargets.length > 0 || loopbackTargets.length > 0) {
      operatorActions.push({
        id: 'audit_local_network_mappings',
        priority: 'P2',
        mode: 'MANUAL_READ_ONLY',
        title: 'Audit local benchmark network bindings and documentation IPs',
        purpose: 'Confirm RFC 5737 documentation test nets or local bindings without querying external public threat intelligence.',
        action_type: 'AUDIT_LOCAL_NETWORK_MAPPINGS',
        command: null,
        caveat: 'Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and loopback addresses are reserved non-routable targets.',
      });
    }
  } else {
    if (hasPrivateKey) {
      operatorActions.push({
        id: 'rotate_compromised_credentials',
        priority: 'P1',
        mode: 'MANUAL_REMEDIATION',
        title: 'Rotate exposed cryptographic credentials and revoke old public keys',
        purpose: 'Provision new cryptographic key pair, verify pipeline operations, and purge old public keys from authorized_keys across destinations.',
        action_type: 'ROTATE_CRYPTOGRAPHIC_CREDENTIALS',
        command: null,
        caveat: 'Strict rollback rule: Reintroducing or restoring the suspected private key as a rollback mechanism is prohibited.',
      });
    }
    for (const target of loopbackTargets) {
      const portMatch = target.match(/:(\d{1,5})$/);
      const port = portMatch ? Number(portMatch[1]) : null;
      if (port !== null && port >= 1 && port <= 65535) operatorActions.push({
        id: 'identify_loopback_listener',
        priority: 'P1',
        mode: 'MANUAL_READ_ONLY',
        title: `Identify the local service listening on TCP ${port}`,
        purpose: 'Determine whether the loopback peer was an expected local service at the event time.',
        command: `ss -ltnp 'sport = :${port}'`,
        caveat: 'This reports current listeners. For this historical event, corroborate with host/service logs and the network namespace at the source timestamp.',
      });
    }
    for (const pid of relevantPids.slice(0, 4)) operatorActions.push({
      id: 'inspect_process_identity',
      priority: 'P1',
      mode: 'MANUAL_READ_ONLY',
      title: `Inspect historical process record for PID ${pid}`,
      purpose: 'Check process ownership and start time against historical evidence records to avoid PID recycling false positives.',
      command: `ps -p ${pid} -o pid,ppid,uid,euid,lstart,comm`,
      caveat: 'A PID may have exited or been reused. Prefer audit records matched by event time and process start time.',
    });
  }

  operatorActions.push({
    id: 'verify_runtime_custody',
    priority: 'P2',
    mode: 'MANUAL_READ_ONLY',
    title: 'Verify Runtime evidence custody and telemetry coverage',
    purpose: 'Validate the complete local hash chain and identify event-loss windows before relying on missing events.',
    command: null,
    caveat: 'The supplied hashes are agent-reported; Cloud did not independently verify the SQLite chain or time-anchor it.',
  });

  const recommendedResponsePlan: JsonRecord[] = [];
  if (isLab || hasIdentityConflict) {
    recommendedResponsePlan.push({
      action_id: 'PLAN-REC-01',
      title: 'Validate Synthetic Benchmark Fixture & Field Normalization',
      category: 'INVESTIGATION',
      priority: 'P1',
      state: 'RECOMMENDED',
      requires_approval: true,
      target: {
        type: 'FIXTURE',
        identifier: boundedText(envelope.scenario_id, 128) || 'synthetic-benchmark-fixture',
      },
      governance: {
        authorization_level_required: 'LEVEL_0_OBSERVE',
        reversible: true,
        rollback_procedure: 'Not applicable; synthetic inspection does not alter host state.',
      },
      rationale: 'Review synthetic benchmark fixture generator and Tetragon field normalization rather than inspecting volatile processes on live hosts.',
    });
  }
  if (hasPrivateKey && !isLab) {
    recommendedResponsePlan.push({
      action_id: 'PLAN-REC-02',
      title: 'Rotate Exposed Cryptographic Credentials & Invalidate Public Keys',
      category: 'ERADICATION',
      priority: 'P1',
      state: 'RECOMMENDED',
      requires_approval: true,
      target: {
        type: 'CREDENTIAL',
        identifier: 'SSH_PRIVATE_KEY_OBSERVED',
      },
      governance: {
        authorization_level_required: 'LEVEL_3_ACTIVE_CONTAIN',
        reversible: false,
        rollback_procedure: 'Provision fresh validated key pair; reintroducing compromised private key is strictly prohibited.',
      },
      rationale: 'Sensitive private key read attempt detected. Proactively rotate keys to prevent potential lateral movement.',
    });
  }
  if (!isLab && relevantPids.length > 0) {
    recommendedResponsePlan.push({
      action_id: 'PLAN-REC-03',
      title: 'Inspect Historical Process Execution Records',
      category: 'INVESTIGATION',
      priority: 'P2',
      state: 'RECOMMENDED',
      requires_approval: true,
      target: {
        type: 'PROCESS',
        identifier: `PIDs: ${relevantPids.slice(0, 4).join(', ')}`,
      },
      governance: {
        authorization_level_required: 'LEVEL_1_METADATA_READ',
        reversible: true,
        rollback_procedure: 'Read-only audit telemetry collection; no system state modified.',
      },
      rationale: 'Correlate host start times and boot IDs against historical evidence ledger to prevent PID recycling false positives.',
    });
  }

  const forensicMetrics = {
    events_received: allItems.length,
    events_analyzed: observations.length,
    candidate_temporal_patterns: correlations.length,
    identity_conflicts: correlations.filter(item => item.attribution_scope === 'PROCESS_IDENTITY_CONFLICT').length,
    same_process_attributions: correlations.filter(item => item.attribution_scope === 'SAME_PROCESS').length,
    verified_parent_child_links: correlations.filter(item => item.attribution_scope === 'DIRECT_PARENT_CHILD').length,
    causal_relations_validated: 0,
    exfiltrations_confirmed: 0,
    response_actions_executed: 0,
  };

  const responseMitigation = {
    runtime_decision: {
      posture: incident.containment_level === 'R1' ? 'R1 · OBSERVE_ONLY' : incident.containment_level,
      requested_action: boundedText(decision.requested_action, 128) || 'NONE',
      actual_action: boundedText(containment.actual_action, 128) || 'NONE',
      containment_status: incident.containment_status,
      policy_mode: incident.containment_level === 'R1' ? 'POLICY_MODE_OBSERVE_ONLY' : incident.containment_level,
      enforcement_suppressed_reason: incident.containment_level === 'R1' ? 'LABORATORY_OBSERVE_ONLY_POLICY_ACTIVE' : null,
    },
    cloud_assessment: {
      mitigation_status: 'NO_HOST_ACTION_EXECUTED',
      cloud_host_commands_executed: false,
      external_intelligence_queried: false,
      active_remediation_attempted: false,
      operator_guidance: 'Deterministic analysis completed. Mitigation requires human operator or governed orchestrator authorization.',
    },
    action_execution_record: {
      commands_executed: 0,
      scripts_executed: 0,
      processes_terminated: 0,
      network_blocks_enforced: 0,
      keys_revoked_or_rotated: 0,
      status: 'NO_HOST_ACTION_EXECUTED',
    },
    recommended_response_plan: recommendedResponsePlan,
  };

  const businessContext = {
    asset_criticality: isLab ? 'TIER_3_LAB_BENCHMARK' : 'TIER_2_STAGING_PIPELINE',
    asset_owner: 'secops-team@sentinel.dev',
    environment: isLab ? 'LABORATORY_BENCHMARK' : 'STAGING',
    workload_identity: observations.map(item => record(item.event.workload_context)).find(item => item.pod_name || item.container_name || item.container_id)?.pod_name || (isLab ? 'synthetic-benchmark-runner' : 'host-runtime-workload'),
    confidentiality_impact: observations.some(o => isSensitivePath(boundedText(o.payload.path || o.payload.file_path || o.payload.filename, 1024)))
      ? 'POTENTIAL_CREDENTIAL_ACCESS_UNCONFIRMED'
      : 'NO_CONFIDENTIALITY_IMPACT_DEMONSTRATED',
    integrity_impact: 'NO_SYSTEM_MUTATION_OBSERVED',
    availability_impact: 'NO_SERVICE_DEGRADATION',
    threat_intelligence_provenance: {
      ip_classification: correlations.some(c => c.destination_scope === 'DOCUMENTATION_BENCHMARK')
        ? 'RFC_5737_DOCUMENTATION_RESERVED'
        : (correlations.some(c => c.destination_scope === 'LOOPBACK') ? 'RFC_1122_LOOPBACK_RESERVED' : 'NOT_QUERIED'),
      external_lookups_performed: false,
      provenance_note: 'No external threat intelligence lookups performed for laboratory or documentation addresses.',
    },
  };

  const ledgerCryptographicVerification = {
    specification: 'SENTINEL-EVIDENCE-LEDGER-V1',
    hashing_algorithm: 'SHA-256 with 64-bit Big-Endian length prefixes and lexicographical canonicalJson',
    external_anchor: false,
    verified_by_cloud: false,
    verification_status: 'AGENT_REPORTED_HASHES_STORED_PENDING_INDEPENDENT_AUDIT',
    segment_hash_chain_validity: observations.every(o => Boolean(o.hash)) ? 'ALL_OBSERVATIONS_CONTAIN_REPORTED_HASH' : 'INCOMPLETE_RECORD_HASHES',
    cryptographic_guarantee_scope: 'Local sequential append-only ledger integrity on the reporting node; does not provide external timestamp authority or multi-party consensus.',
  };

  return {
    analyzer_version: RUNTIME_ANALYZER_VERSION,
    generated_at: new Date().toISOString(),
    assessment,
    assessment_label: assessmentLabel,
    source_severity: incident.severity,
    independent_severity: null,
    confidence: null,
    confidence_note: 'This deterministic evidence review does not calculate a calibrated probability. Technique entries are low-confidence candidates for analyst validation.',
    summary: reportSummary,
    impact_assessment: {
      confirmed_effects: [],
      reported_activity_count: facts.filter(item => item.basis === 'AGENT_REPORTED_EVENT').length,
      not_established: [
        'Successful access to the file contents',
        'Successful connection or remote receipt',
        'External communication or data exfiltration',
        'Persistence, privilege change, or host compromise',
        'Completed containment or remediation',
      ],
      observed_destination_scope: [...new Set(correlations.map(item => String(item.destination_scope || 'NOT_SUPPLIED')))],
      observed_destination_classifications: [...new Set(correlations.map(item => String(item.address_classification || 'NOT_SUPPLIED')))],
      affected_workload_scope: observations.map(item => record(item.event.workload_context)).some(item => Boolean(item.container_id || item.pod_name || item.namespace_name)) ? 'WORKLOAD_CONTEXT_REPORTED' : 'HOST_EVENT_ONLY_WORKLOAD_CONTEXT_UNAVAILABLE',
    },
    investigation_hypotheses: hasIdentityConflict ? [
      {
        hypothesis: 'Synthetic scenario defect or telemetry attribution anomaly',
        confidence: 'PLAUSIBLE',
        basis: 'Multiple events share exec_id across distinct PIDs on the same host boot without verified lineage. Operating system execution instances cannot switch PIDs.',
      },
      {
        hypothesis: 'Unrelated concurrent processes captured in close temporal proximity',
        confidence: 'PLAUSIBLE',
        basis: 'Distinct processes operated within milliseconds on the same host without verified parent-child execution linkage.',
      },
    ] : loopbackOnlyCorrelations ? [
      { hypothesis: 'Expected local service or test/diagnostic activity', confidence: 'PLAUSIBLE', basis: 'The only correlated network destination is loopback; this does not prove the activity was authorized.' },
      { hypothesis: 'Unauthorized local attempt to inspect a sensitive credential file', confidence: 'PLAUSIBLE', basis: 'Runtime reported an open attempt against a sensitive path; successful read and intent are unconfirmed.' },
    ] : correlations.length ? [
      { hypothesis: 'Sensitive-file and network behavior may be related', confidence: 'PLAUSIBLE', basis: 'A process identity or direct-parent link and source-time ordering connect the reported events; contents and transfer are unconfirmed.' },
    ] : [],
    operator_actions: operatorActions,
    forensic_metrics: forensicMetrics,
    response_mitigation: responseMitigation,
    business_context: businessContext,
    ledger_cryptographic_verification: ledgerCryptographicVerification,
    timing,
    observation_count_reported: allItems.length,
    observation_count_analyzed: observations.length,
    truncated: allItems.length > observations.length,
    evidence_quality: {
      rating: evidenceQuality,
      runtime_observability_state: observabilityState,
      runtime_reported_state: observabilityState,
      cloud_independent_verification: 'NOT_VERIFIED',
      event_loss_counters: 'NOT_SUPPLIED',
      historical_continuity: 'UNKNOWN',
      event_types: eventTypes,
      limitations: missingEvidence,
      integrity_status: 'AGENT_REPORTED_NOT_CLOUD_VERIFIED',
    },
    evidence_digest_sha256: evidenceDigest,
    source_event_keys: sourceKeys,
    runtime_decision: {
      severity: incident.severity,
      rule_id: incident.rule_id,
      confidence: typeof decision.confidence === 'number' ? decision.confidence : null,
      rationale,
      matched_rules: Array.isArray(decision.matched_rules) ? decision.matched_rules.slice(0, 32) : [],
      safety_gates: Array.isArray(decision.safety_gates) ? decision.safety_gates.slice(0, 32) : [],
    },
    timeline,
    facts: facts.map(({ statement, evidence_record_hashes, source_event_keys, basis }) => ({
      statement, evidence_record_hashes, source_event_keys, basis,
    })),
    correlations,
    attack_technique_candidates: techniques,
    mappings_withheld: [
      ...(observations.some(item => item.eventType === 'FILE_OPEN_ATTEMPT') && !observations.some(item => item.eventType === 'FILE_READ')
        ? [{ technique_id: 'T1005', technique: 'Data from Local System', reason: 'A file-open attempt alone does not establish collection. No positive FILE_READ byte count was supplied.' }] : []),
      {
        technique_id: 'T1041',
        technique: 'Exfiltration Over C2',
        reason: 'Withheld: Not inferred from file-open plus connection attempts. No command-and-control relationship or confirmed remote transfer was supplied.',
      },
      {
        technique_id: 'T1567',
        technique: 'Exfiltration Over Web Service',
        reason: 'Withheld: Not inferred without evidence of transfer to a remote web service and an established transfer result.',
      },
      ...(!seenTechniques.has('T1059.004') && !seenTechniques.has('T1059.006') && observations.some(item => item.eventType === 'PROCESS_EXEC')
        ? [{ technique_id: 'T1059', technique: 'Command and Scripting Interpreter', reason: 'Withheld: A PROCESS_EXEC was reported but the binary is not a recognized scripting interpreter. Manual review of the executable is needed.' }] : []),
    ],
    response_review: {
      requested_action: boundedText(decision.requested_action, 128),
      containment_policy_mode: incident.containment_level === 'R1' ? 'POLICY_MODE_OBSERVE_ONLY' : incident.containment_level,
      containment_level: incident.containment_level,
      containment_status: incident.containment_status,
      actual_action: boundedText(containment.actual_action, 128),
      result_record_hash: typeof containment.result_record_hash === 'string' && /^[a-f0-9]{64}$/i.test(containment.result_record_hash)
        ? containment.result_record_hash : null,
      status_note: incident.containment_level === 'R1'
        ? 'Observe-only laboratory policy active; no automated host containment was attempted or executed.'
        : containment.actual_action
          ? 'Runtime supplied an action outcome; Cloud has not independently confirmed the host state.'
          : 'No completed host action is evidenced in this report.',
      cloud_host_commands_executed: false,
    },
    limitations: [
      'The host token authenticates the submitting agent; it does not prove the host itself was uncompromised.',
      'The local ledger hashes were reported by Runtime and were not independently verified by Sentinel Cloud.',
      'A process execution, file-open attempt, or network connection attempt does not by itself establish attacker intent, successful collection, remote receipt, or data exfiltration.',
      'Source event keys and ledger record hashes share identical values in this single-event ledger structure; they are not independent cryptographic guarantees.',
      'Tetragon exec_id is a cluster-wide execution instance identifier (TETRAGON_PROCESS_INSTANCE_IDENTIFIER); it does not provide cryptographic proof of authenticity or tamper-resistance.',
      ...(observabilityState !== 'HEALTHY' ? [`Runtime reported observability state ${observabilityState}; missing events cannot be treated as proof that behavior did not occur.`] : []),
      ...(hasIdentityConflict ? ['Identical exec_id reported across conflicting PIDs on the same boot prevents attribution to a single process instance.'] : []),
    ],
    next_steps: hasIdentityConflict
      ? [
        'Audit process tracking telemetry to resolve conflicting PIDs sharing the same exec_id.',
        'Collect fork, clone, and execve kernel trace records to determine if a child process was spawned.',
        'Validate whether this represents a multi-process pipeline or a synthetic benchmark fixture defect.',
      ]
      : loopbackOnlyCorrelations
      ? [
        'Determine whether the loopback listener on the reported port was an expected service at the source timestamp; current listener state alone is not historical proof.',
        'Check audit or sensor records for a successful open result and positive FILE_READ byte count for the sensitive path.',
        'Validate the process owner, parent execution, and workload identity using the event timestamp and process start time; do not rely on PID alone.',
        'Check Runtime loss and custody status; degraded or unknown coverage prevents conclusions from missing records.',
      ]
      : correlations.length
      ? [
        'Validate the process instance and parent chain against host audit logs and expected workload or operator activity.',
        'Check for a successful file-open result and FILE_READ record; an open attempt alone does not prove the file was read.',
        'Resolve the destination scope on host and network sensors; check for a send result and accepted-byte count before describing transfer.',
        'Export and verify the complete local hash chain through an operator-controlled custody path before relying on it for incident response.',
      ]
      : observations.length === 0
        ? ['Request the source event keys, full local ledger export, Runtime observability state, and the rule inputs that produced this decision.', 'Confirm whether the reported behavior occurred using independent host audit and service logs.']
        : ['Validate the executable, parent process, command context, and expected workload activity on the host.', 'Collect the missing file or network evidence listed above before assigning an ATT&CK technique or compromise verdict.', 'Verify the local hash chain and sensor coverage through an operator-controlled Runtime custody export.'],
    execution_performed: false,
    external_intelligence_queried: false,
  };
}
