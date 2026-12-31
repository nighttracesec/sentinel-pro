import { classifySyntheticFixture } from './synthetic-fixture';

// Provenance tags for each extracted field
export type ParameterProvenance =
  | 'EXTRACTED_FROM_EVENT'
  | 'DERIVED_FROM_MULTIPLE_EVENTS'
  | 'OPERATOR_SUPPLIED'
  | 'CONFLICTING'
  | 'UNKNOWN';

export interface TaggedValue<T = string | number | null> {
  value: T;
  provenance: ParameterProvenance;
  source_events: string[];  // event keys or indices
  field_paths?: string[];   // JSON path in source observation
  all_values?: T extends readonly (infer U)[] ? U[] : T[]; // present when CONFLICTING, all observed values
}

export interface ExtractedForensicParameters {
  host_id: TaggedValue;
  boot_id: TaggedValue;
  exec_ids: TaggedValue<string[]>;         // all exec_ids seen
  parent_exec_ids: TaggedValue<string[]>;  // all parent_exec_ids seen
  host_pids: TaggedValue<number[]>;        // all host PIDs seen
  container_pids: TaggedValue<number[]>;
  ppids: TaggedValue<number[]>;
  binaries: TaggedValue<string[]>;
  file_paths: TaggedValue<string[]>;
  destination_ips: TaggedValue<string[]>;
  destination_ports: TaggedValue<number[]>;
  timestamps: TaggedValue<string[]>;
  pid_conflicts: PidConflict[];           // cases where exec_id maps to multiple PIDs
  event_types: string[];
  is_synthetic: boolean;
  synthetic_reason: string | null;
  scenario_id: string | null;
}

export interface PidConflict {
  exec_id: string;
  pids_observed: number[];
  event_indices: number[];
  field_paths: string[];
  conflict_description: string;
}

// RFC 5737 documentation/test IP ranges
const RFC5737_PREFIXES = ['192.0.2.', '198.51.100.', '203.0.113.'];

function isRfc5737(ip: string): boolean {
  return RFC5737_PREFIXES.some(prefix => ip.startsWith(prefix));
}

function makeTaggedArray<T>(
  items: { value: T; eventIdx: string; fieldPath?: string }[]
): TaggedValue<T[]> {
  if (items.length === 0) {
    return { value: [] as T[], provenance: 'UNKNOWN', source_events: [], field_paths: [] };
  }
  const distinct = [...new Set(items.map(i => i.value))] as T[];
  const sourceEvents = [...new Set(items.map(i => i.eventIdx))];
  const fieldPaths = [...new Set(items.map(i => i.fieldPath).filter((p): p is string => Boolean(p)))];
  const prov: ParameterProvenance = sourceEvents.length === 1
    ? 'EXTRACTED_FROM_EVENT'
    : 'DERIVED_FROM_MULTIPLE_EVENTS';
  return { value: distinct, provenance: prov, source_events: sourceEvents, field_paths: fieldPaths };
}

export function extractForensicParameters(incident: {
  sanitized_envelope?: Record<string, unknown>;
  rule_id?: string;
  actor_id?: string;
}): ExtractedForensicParameters {
  const env = incident.sanitized_envelope ?? {};
  const source = (env.source as Record<string, unknown>) ?? {};
  const envIdentity = (env.identity as Record<string, unknown>) ?? {};
  const observations = (env.observations as Record<string, unknown>[]) ?? [];

  // ---- source-level fields ----
  let rawHostId = (source.host_id as string | undefined) ?? (envIdentity.host_id as string | undefined);
  let rawBootId = (source.boot_id as string | undefined) ?? (envIdentity.boot_id as string | undefined);
  let hostIdPath = rawHostId ? (source.host_id ? 'source.host_id' : 'identity.host_id') : undefined;
  let bootIdPath = rawBootId ? (source.boot_id ? 'source.boot_id' : 'identity.boot_id') : undefined;

  // ---- per-observation collection ----
  const execIdItems: { value: string; eventIdx: string; fieldPath: string }[] = [];
  const parentExecIdItems: { value: string; eventIdx: string; fieldPath: string }[] = [];
  const hostPidItems: { value: number; eventIdx: string; fieldPath: string }[] = [];
  const containerPidItems: { value: number; eventIdx: string; fieldPath: string }[] = [];
  const ppidItems: { value: number; eventIdx: string; fieldPath: string }[] = [];
  const binaryItems: { value: string; eventIdx: string; fieldPath: string }[] = [];
  const filePathItems: { value: string; eventIdx: string; fieldPath: string }[] = [];
  const destIpItems: { value: string; eventIdx: string; fieldPath: string }[] = [];
  const destPortItems: { value: number; eventIdx: string; fieldPath: string }[] = [];
  const timestampItems: { value: string; eventIdx: string; fieldPath: string }[] = [];
  const eventTypes: string[] = [];

  // For PID conflict detection: exec_id -> list of {pid, idx, fieldPath}
  const execIdToPids = new Map<string, { pid: number; idx: number; fieldPath: string }[]>();

  for (let i = 0; i < observations.length; i++) {
    const obs = observations[i];
    const idx = String(i);
    const execCtx = typeof obs.execution_context === 'object' && obs.execution_context !== null
      ? (obs.execution_context as Record<string, unknown>)
      : {};
    const event = typeof obs.event === 'object' && obs.event !== null
      ? (obs.event as Record<string, unknown>)
      : {};
    const procId = typeof event.process_identity === 'object' && event.process_identity !== null
      ? (event.process_identity as Record<string, unknown>)
      : {};
    const payload = typeof event.payload === 'object' && event.payload !== null
      ? (event.payload as Record<string, unknown>)
      : (typeof obs.payload === 'object' && obs.payload !== null ? (obs.payload as Record<string, unknown>) : {});

    // Helper to find first matching key across structures with field path provenance
    const findValue = (key: string): { val: unknown; path: string } | null => {
      if (procId[key] !== undefined && procId[key] !== null) return { val: procId[key], path: `observations[${i}].event.process_identity.${key}` };
      if (execCtx[key] !== undefined && execCtx[key] !== null) return { val: execCtx[key], path: `observations[${i}].execution_context.${key}` };
      if (payload[key] !== undefined && payload[key] !== null) return { val: payload[key], path: `observations[${i}].event.payload.${key}` };
      if (event[key] !== undefined && event[key] !== null) return { val: event[key], path: `observations[${i}].event.${key}` };
      return null;
    };

    // host_id and boot_id fallback from process_identity if not found in source
    if (!rawHostId) {
      const h = findValue('host_id');
      if (h?.val) { rawHostId = String(h.val); hostIdPath = h.path; }
    }
    if (!rawBootId) {
      const b = findValue('boot_id');
      if (b?.val) { rawBootId = String(b.val); bootIdPath = b.path; }
    }

    // exec_id
    const eidObj = findValue('exec_id');
    const eidStr = eidObj ? String(eidObj.val) : null;
    if (eidStr) {
      execIdItems.push({ value: eidStr, eventIdx: idx, fieldPath: eidObj!.path });
    }

    // parent_exec_id
    const peidObj = findValue('parent_exec_id');
    if (peidObj) {
      parentExecIdItems.push({ value: String(peidObj.val), eventIdx: idx, fieldPath: peidObj.path });
    }

    // host pid
    const pidObj = findValue('pid') ?? findValue('host_pid');
    if (pidObj && !isNaN(Number(pidObj.val))) {
      const pidNum = Number(pidObj.val);
      hostPidItems.push({ value: pidNum, eventIdx: idx, fieldPath: pidObj.path });

      const trackingEid = eidStr ?? `__no_exec_id_${i}`;
      if (!execIdToPids.has(trackingEid)) execIdToPids.set(trackingEid, []);
      execIdToPids.get(trackingEid)!.push({ pid: pidNum, idx: i, fieldPath: pidObj.path });
    }

    // container_pid
    const cpidObj = findValue('container_pid');
    if (cpidObj && !isNaN(Number(cpidObj.val))) {
      containerPidItems.push({ value: Number(cpidObj.val), eventIdx: idx, fieldPath: cpidObj.path });
    }

    // ppid
    const ppidObj = findValue('ppid') ?? findValue('parent_host_pid');
    if (ppidObj && !isNaN(Number(ppidObj.val))) {
      ppidItems.push({ value: Number(ppidObj.val), eventIdx: idx, fieldPath: ppidObj.path });
    }

    // binary
    const binObj = findValue('binary') ?? findValue('binary_path') ?? findValue('executable_path');
    if (binObj && typeof binObj.val === 'string' && binObj.val.trim()) {
      binaryItems.push({ value: String(binObj.val), eventIdx: idx, fieldPath: binObj.path });
    }

    // file paths from payload
    for (const key of ['path', 'file_path', 'filename']) {
      if (payload[key] != null && typeof payload[key] === 'string' && payload[key].trim()) {
        filePathItems.push({ value: String(payload[key]), eventIdx: idx, fieldPath: `observations[${i}].event.payload.${key}` });
      }
    }

    // destination_ip
    const destIpObj = findValue('destination_ip') ?? findValue('destination_host') ?? findValue('host');
    if (destIpObj && typeof destIpObj.val === 'string' && destIpObj.val.trim()) {
      destIpItems.push({ value: String(destIpObj.val), eventIdx: idx, fieldPath: destIpObj.path });
    }

    // destination_port
    const destPortObj = findValue('destination_port') ?? findValue('port');
    if (destPortObj && !isNaN(Number(destPortObj.val))) {
      destPortItems.push({ value: Number(destPortObj.val), eventIdx: idx, fieldPath: destPortObj.path });
    }

    // timestamps
    const tsObj = findValue('timestamp') ?? findValue('source_timestamp');
    if (tsObj) {
      timestampItems.push({ value: String(tsObj.val), eventIdx: idx, fieldPath: tsObj.path });
    }

    // event_type
    const rawEventType = event.event_type ?? obs.event_type;
    if (rawEventType != null) {
      const et = String(rawEventType);
      if (!eventTypes.includes(et)) eventTypes.push(et);
    }
  }

  // ---- PID conflict detection ----
  const pid_conflicts: PidConflict[] = [];
  for (const [eid, entries] of execIdToPids.entries()) {
    if (eid.startsWith('__no_exec_id_')) continue;
    const distinctPids = [...new Set(entries.map(e => e.pid))];
    if (distinctPids.length > 1) {
      pid_conflicts.push({
        exec_id: eid,
        pids_observed: distinctPids,
        event_indices: entries.map(e => e.idx),
        field_paths: entries.map(e => e.fieldPath),
        conflict_description: `exec_id '${eid}' observed with ${distinctPids.length} distinct host PIDs: [${distinctPids.join(', ')}]. A single active OS process instance cannot change its PID.`,
      });
    }
  }

  // ---- Synthetic detection ----
  const fixtureClassification = classifySyntheticFixture(env);
  const is_synthetic = fixtureClassification.isSynthetic;
  const synthetic_reason = fixtureClassification.reason;
  const scenario_id = (env.scenario_id as string) || null;

  const host_id: TaggedValue = rawHostId != null
    ? { value: rawHostId, provenance: 'EXTRACTED_FROM_EVENT', source_events: ['source'], field_paths: hostIdPath ? [hostIdPath] : [] }
    : { value: null, provenance: 'UNKNOWN', source_events: [], field_paths: [] };

  const boot_id: TaggedValue = rawBootId != null
    ? { value: rawBootId, provenance: 'EXTRACTED_FROM_EVENT', source_events: ['source'], field_paths: bootIdPath ? [bootIdPath] : [] }
    : { value: null, provenance: 'UNKNOWN', source_events: [], field_paths: [] };

  return {
    host_id,
    boot_id,
    exec_ids: makeTaggedArray(execIdItems),
    parent_exec_ids: makeTaggedArray(parentExecIdItems),
    host_pids: {
      value: [...new Set(hostPidItems.map(i => i.value))],
      provenance: pid_conflicts.length > 0
        ? 'CONFLICTING'
        : (hostPidItems.length > 1 && new Set(hostPidItems.map(i => i.value)).size === 1
          ? 'DERIVED_FROM_MULTIPLE_EVENTS'
          : (hostPidItems.length === 1 ? 'EXTRACTED_FROM_EVENT' : 'UNKNOWN')),
      source_events: [...new Set(hostPidItems.map(i => i.eventIdx))],
      field_paths: [...new Set(hostPidItems.map(i => i.fieldPath))],
      all_values: pid_conflicts.length > 0 ? [...new Set(hostPidItems.map(i => i.value))] : undefined,
    },
    container_pids: makeTaggedArray(containerPidItems),
    ppids: makeTaggedArray(ppidItems),
    binaries: makeTaggedArray(binaryItems),
    file_paths: makeTaggedArray(filePathItems),
    destination_ips: makeTaggedArray(destIpItems),
    destination_ports: makeTaggedArray(destPortItems),
    timestamps: makeTaggedArray(timestampItems),
    pid_conflicts,
    event_types: eventTypes,
    is_synthetic,
    synthetic_reason,
    scenario_id,
  };
}
