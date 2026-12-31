import { randomBytes, createHash } from 'node:crypto';
import { canonicalJson } from './incident-ingest';

export type InvestigationPlaybookId =
  | 'LINUX.PROCESS.IDENTITY'
  | 'LINUX.PROCESS.TREE'
  | 'LINUX.PROCESS.HISTORY'
  | 'LINUX.NETWORK.SOCKETS'
  | 'LINUX.NETWORK.CONNECTIONS'
  | 'LINUX.NETWORK.CONNECTION_HISTORY'
  | 'LINUX.CONTAINER.NAMESPACES'
  | 'LINUX.CONTAINER.MOUNTS'
  | 'LINUX.FILE.METADATA'
  | 'LINUX.FILE.ACCESS_HISTORY'
  | 'LINUX.SENSOR.HEALTH'
  | 'LINUX.EVIDENCE.VERIFY'
  | 'CLOUD.FIXTURE.VALIDATE'
  | 'CLOUD.EVENT_NORMALIZATION.AUDIT'
  | 'CLOUD.RUNTIME.OBSERVABILITY_REVIEW'
  | 'CLOUD.EVIDENCE.CHAIN_RECOMPUTE';

export type AuthorizationLevel = 'L0_PASSIVE_READ' | 'L1_EXTENDED_COLLECT' | 'L2_REVERSIBLE_CONTAIN' | 'L3_DESTRUCTIVE_RESPONSE';

export type TaskStatus = 
  | 'PENDING'
  | 'DISPATCHED'
  | 'COMPLETED'
  | 'EXPIRED'
  | 'REJECTED'
  | 'FAILED'
  | 'TIMED_OUT';

export interface PlaybookDefinition {
  playbook_id: InvestigationPlaybookId;
  version: string;
  authorization_level: AuthorizationLevel;
  title: string;
  description: string;
  max_output_bytes: number;
  default_timeout_ms: number;
  allowed_scope_keys: string[];
  adapter_type: 'HOST_DISPATCH' | 'CLOUD_LOCAL';
  sensitivity_classification: 'LOW' | 'MEDIUM' | 'HIGH';
  redaction_policy: string;
}

export const PLAYBOOK_REGISTRY: Record<InvestigationPlaybookId, PlaybookDefinition> = {
  'LINUX.PROCESS.IDENTITY': {
    playbook_id: 'LINUX.PROCESS.IDENTITY',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Linux Process Identity Probe',
    description: 'Inspect process start time, host PID, container PID, namespaces, and credentials via /proc/pid/status without collecting process environment secrets.',
    max_output_bytes: 16384,
    default_timeout_ms: 3000,
    allowed_scope_keys: ['pid', 'host_pid', 'boot_id'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'REDACT_ENV_VARS',
  },
  'LINUX.PROCESS.TREE': {
    playbook_id: 'LINUX.PROCESS.TREE',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Linux Process Hierarchy & Lineage Probe',
    description: 'Collect genealogical parent-child and ancestor process chain from kernel audit and procfs without invoking external binaries.',
    max_output_bytes: 32768,
    default_timeout_ms: 4000,
    allowed_scope_keys: ['pid', 'pids', 'boot_id'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'REDACT_ENV_VARS',
  },
  'LINUX.PROCESS.HISTORY': {
    playbook_id: 'LINUX.PROCESS.HISTORY',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Linux Process Execution History Probe',
    description: 'Historical process events read from the local tamper-evident Runtime ledger. Zero host state mutation.',
    max_output_bytes: 65536,
    default_timeout_ms: 5000,
    allowed_scope_keys: ['pid', 'exec_id', 'boot_id'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'REDACT_ENV_VARS',
  },
  'LINUX.NETWORK.SOCKETS': {
    playbook_id: 'LINUX.NETWORK.SOCKETS',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Network Socket Listener Table Probe',
    description: 'Read the target process network namespace socket tables and correlate socket inode numbers with that process file descriptors. No packet or payload capture.',
    max_output_bytes: 32768,
    default_timeout_ms: 3000,
    allowed_scope_keys: ['pid'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NO_PAYLOAD',
  },
  'LINUX.NETWORK.CONNECTIONS': {
    playbook_id: 'LINUX.NETWORK.CONNECTIONS',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Active TCP/UDP Connection Counter & State Probe',
    description: 'Read bounded procfs socket rows for the incident process or an evidence-derived destination. No network probes or payload capture.',
    max_output_bytes: 32768,
    default_timeout_ms: 3000,
    allowed_scope_keys: ['destination_ip', 'destination_port', 'pid'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NO_PAYLOAD',
  },
  'LINUX.NETWORK.CONNECTION_HISTORY': {
    playbook_id: 'LINUX.NETWORK.CONNECTION_HISTORY',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Historical Network Connection Telemetry Probe',
    description: 'Historical outbound connection events from agent telemetry buffer for a given destination or pid. No live socket inspection.',
    max_output_bytes: 65536,
    default_timeout_ms: 5000,
    allowed_scope_keys: ['pid', 'destination_ip', 'destination_port'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NO_PAYLOAD',
  },
  'LINUX.CONTAINER.NAMESPACES': {
    playbook_id: 'LINUX.CONTAINER.NAMESPACES',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Container Isolation & Namespace Boundary Probe',
    description: 'Compare pid_ns, mnt_ns, net_ns, and cgroup controller paths between suspect process and init (PID 1) to evaluate escape boundaries.',
    max_output_bytes: 16384,
    default_timeout_ms: 3000,
    allowed_scope_keys: ['pid', 'container_id'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'MEDIUM',
    redaction_policy: 'REDACT_ENV_VARS',
  },
  'LINUX.CONTAINER.MOUNTS': {
    playbook_id: 'LINUX.CONTAINER.MOUNTS',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Workload Mount Table & Volume Isolation Probe',
    description: 'Read /proc/pid/mountinfo to detect host root bind-mounts or procfs leaks without reading file contents.',
    max_output_bytes: 32768,
    default_timeout_ms: 3000,
    allowed_scope_keys: ['pid', 'container_id'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'MEDIUM',
    redaction_policy: 'NO_FILE_CONTENTS',
  },
  'LINUX.FILE.METADATA': {
    playbook_id: 'LINUX.FILE.METADATA',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'File System Inode & Stat Metadata Probe',
    description: 'Inspect file existence, permissions (mode), owner (uid/gid), size, and mtime without opening or transferring file contents.',
    max_output_bytes: 8192,
    default_timeout_ms: 2000,
    allowed_scope_keys: ['path', 'pid'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NO_FILE_CONTENTS',
  },
  'LINUX.FILE.ACCESS_HISTORY': {
    playbook_id: 'LINUX.FILE.ACCESS_HISTORY',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Historical File Access Telemetry Probe',
    description: 'Historical file access events from agent sensor telemetry buffer for a given path prefix. No file contents transferred.',
    max_output_bytes: 32768,
    default_timeout_ms: 4000,
    allowed_scope_keys: ['path', 'pid'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NO_FILE_CONTENTS',
  },
  'LINUX.SENSOR.HEALTH': {
    playbook_id: 'LINUX.SENSOR.HEALTH',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Runtime Sensor Continuity & Loss Counter Probe',
    description: 'Read the latest locally recorded Tetragon health/loss metric sample, recent collector state, and Runtime process health. Missing counters remain UNKNOWN.',
    max_output_bytes: 16384,
    default_timeout_ms: 3000,
    allowed_scope_keys: ['host_id'],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NONE',
  },
  'CLOUD.RUNTIME.OBSERVABILITY_REVIEW': {
    playbook_id: 'CLOUD.RUNTIME.OBSERVABILITY_REVIEW',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Cloud Runtime Observability & Telemetry Audit',
    description: 'Analyze heartbeats, drop counters, gaps, and observability state previously reported by Runtime. Cloud-local analysis; zero host dispatch.',
    max_output_bytes: 16384,
    default_timeout_ms: 2000,
    allowed_scope_keys: ['incident_id', 'host_id'],
    adapter_type: 'CLOUD_LOCAL',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NONE',
  },
  'CLOUD.EVIDENCE.CHAIN_RECOMPUTE': {
    playbook_id: 'CLOUD.EVIDENCE.CHAIN_RECOMPUTE',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Cloud Evidence Ledger Chain Recomputation',
    description: 'Recalculate a complete ledger chain only when all original records and their canonical encoding are available. Agent-reported hashes alone are insufficient.',
    max_output_bytes: 65536,
    default_timeout_ms: 3000,
    allowed_scope_keys: ['incident_id'],
    adapter_type: 'CLOUD_LOCAL',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NONE',
  },
  'LINUX.EVIDENCE.VERIFY': {
    playbook_id: 'LINUX.EVIDENCE.VERIFY',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Evidence Ledger Hash Chain Recalculation Probe',
    description: 'Recalculate local SQLite ledger hash segment using canonical length-prefixed formula and verify unbroken sequence.',
    max_output_bytes: 16384,
    default_timeout_ms: 15000,
    allowed_scope_keys: [],
    adapter_type: 'HOST_DISPATCH',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NONE',
  },
  'CLOUD.FIXTURE.VALIDATE': {
    playbook_id: 'CLOUD.FIXTURE.VALIDATE',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Cloud Fixture Consistency Validator',
    description: 'Cloud-side validation of synthetic test fixture consistency and field normalization. No host dispatch.',
    max_output_bytes: 16384,
    default_timeout_ms: 2000,
    allowed_scope_keys: ['scenario_id', 'incident_id'],
    adapter_type: 'CLOUD_LOCAL',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NONE',
  },
  'CLOUD.EVENT_NORMALIZATION.AUDIT': {
    playbook_id: 'CLOUD.EVENT_NORMALIZATION.AUDIT',
    version: '1.0.0',
    authorization_level: 'L0_PASSIVE_READ',
    title: 'Cloud Event Normalization Audit',
    description: 'Cloud-side audit of event normalization, PID/exec_id mapping consistency, and field coverage. No host dispatch.',
    max_output_bytes: 16384,
    default_timeout_ms: 2000,
    allowed_scope_keys: ['incident_id'],
    adapter_type: 'CLOUD_LOCAL',
    sensitivity_classification: 'LOW',
    redaction_policy: 'NONE',
  },
};

export interface InvestigationTask {
  task_id: string;
  incident_id: string;
  host_id: string;
  playbook_id: InvestigationPlaybookId;
  playbook_version: string;
  authorization: {
    level: AuthorizationLevel;
    approval_mode: 'PRE_AUTHORIZED_POLICY' | 'MANUAL_ANALYST_APPROVAL';
    approved_by: string;
    expires_at: string;
  };
  scope: Record<string, unknown>;
  limits: {
    timeout_ms: number;
    max_output_bytes: number;
  };
  nonce: string;
  status: TaskStatus;
  created_at: string;
  dispatched_at: string | null;
  completed_at: string | null;
  result: Record<string, unknown> | null;
  error: string | null;
}

// Deprecated prototype only. This process-local Map is not durable or safe for
// dispatch. API routes must not create or poll these tasks until a transactional
// shared queue, lease/claim semantics, and an allowlisted Runtime executor exist.
const globalTaskStore = new Map<string, InvestigationTask>();

export function createInvestigationTask(params: {
  incident_id: string;
  host_id: string;
  playbook_id: InvestigationPlaybookId;
  scope?: Record<string, unknown>;
  approved_by?: string;
  timeout_ms?: number;
  is_synthetic?: boolean;
}): InvestigationTask {
  const playbook = PLAYBOOK_REGISTRY[params.playbook_id];
  if (!playbook) {
    throw new Error(`Unknown playbook_id: ${params.playbook_id}`);
  }

  // Synthetic incident guard: block HOST_DISPATCH playbooks
  if (params.is_synthetic === true && playbook.adapter_type === 'HOST_DISPATCH') {
    throw new Error('Synthetic incident: HOST_DISPATCH playbooks are blocked. Use CLOUD_LOCAL playbooks only.');
  }

  const nonce = randomBytes(16).toString('hex');
  const taskId = `inv_task_${createHash('sha256').update(`${params.incident_id}_${params.playbook_id}_${nonce}_${Date.now()}`).digest('hex').slice(0, 24)}`;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 15 * 60 * 1000).toISOString(); // 15 mins window

  const filteredScope: Record<string, unknown> = {};
  if (params.scope) {
    for (const [k, v] of Object.entries(params.scope)) {
      if (playbook.allowed_scope_keys.length === 0 || playbook.allowed_scope_keys.includes(k)) {
        filteredScope[k] = v;
      }
    }
  }

  const task: InvestigationTask = {
    task_id: taskId,
    incident_id: params.incident_id,
    host_id: params.host_id,
    playbook_id: playbook.playbook_id,
    playbook_version: playbook.version,
    authorization: {
      level: playbook.authorization_level,
      approval_mode: 'PRE_AUTHORIZED_POLICY',
      approved_by: params.approved_by || 'secops-orchestrator',
      expires_at: expiresAt,
    },
    scope: filteredScope,
    limits: {
      timeout_ms: params.timeout_ms || playbook.default_timeout_ms,
      max_output_bytes: playbook.max_output_bytes,
    },
    nonce,
    status: 'PENDING',
    created_at: now.toISOString(),
    dispatched_at: null,
    completed_at: null,
    result: null,
    error: null,
  };

  globalTaskStore.set(taskId, task);
  return task;
}

export function pollPendingTasksForHost(host_id: string): InvestigationTask[] {
  const now = new Date().toISOString();
  const tasks: InvestigationTask[] = [];

  for (const task of globalTaskStore.values()) {
    if (task.host_id === host_id && task.status === 'PENDING') {
      if (task.authorization.expires_at < now) {
        task.status = 'EXPIRED';
        continue;
      }
      task.status = 'DISPATCHED';
      task.dispatched_at = now;
      tasks.push(task);
    }
  }

  return tasks;
}

export function recordTaskResult(params: {
  task_id: string;
  host_id: string;
  success: boolean;
  result?: Record<string, unknown>;
  error?: string;
}): InvestigationTask {
  const task = globalTaskStore.get(params.task_id);
  if (!task) {
    throw new Error(`Task ${params.task_id} not found`);
  }
  if (task.host_id !== params.host_id) {
    throw new Error(`Host ID mismatch for task ${params.task_id}`);
  }

  const now = new Date().toISOString();
  task.completed_at = now;

  if (params.success) {
    task.status = 'COMPLETED';
    task.result = params.result || {};
    task.error = null;
  } else {
    task.status = 'FAILED';
    task.error = params.error || 'Host execution reported failure';
  }

  return task;
}

export function getTasksForIncident(incident_id: string): InvestigationTask[] {
  return Array.from(globalTaskStore.values()).filter(t => t.incident_id === incident_id);
}

export function getAllTasks(): InvestigationTask[] {
  return Array.from(globalTaskStore.values());
}

// Investigation Packages — groupings of playbooks by investigation goal
export const INVESTIGATION_PACKAGES: Record<string, {
  title: string;
  playbook_ids: InvestigationPlaybookId[];
  description: string;
  adapter_type: 'HOST_DISPATCH' | 'CLOUD_LOCAL';
}> = {
  PROCESS_IDENTITY_INVESTIGATION: {
    title: 'Process Identity Conflict Investigation',
    playbook_ids: ['LINUX.PROCESS.IDENTITY', 'LINUX.PROCESS.TREE', 'LINUX.PROCESS.HISTORY'],
    description: 'Resolve exec_id-to-PID mapping conflicts and confirm authoritative process identity.',
    adapter_type: 'HOST_DISPATCH',
  },
  SUSPICIOUS_NETWORK_INVESTIGATION: {
    title: 'Suspicious Network Connection Investigation',
    playbook_ids: ['LINUX.NETWORK.SOCKETS', 'LINUX.NETWORK.CONNECTIONS', 'LINUX.NETWORK.CONNECTION_HISTORY'],
    description: 'Enumerate and validate network connections associated with the suspect process.',
    adapter_type: 'HOST_DISPATCH',
  },
  SENSITIVE_FILE_ACCESS_INVESTIGATION: {
    title: 'Sensitive File Access Investigation',
    playbook_ids: ['LINUX.FILE.METADATA', 'LINUX.FILE.ACCESS_HISTORY'],
    description: 'Confirm access to sensitive file paths and assess exposure scope.',
    adapter_type: 'HOST_DISPATCH',
  },
  CONTAINER_BOUNDARY_INVESTIGATION: {
    title: 'Container Namespace Boundary Investigation',
    playbook_ids: ['LINUX.CONTAINER.NAMESPACES', 'LINUX.CONTAINER.MOUNTS'],
    description: 'Determine whether the process has crossed container isolation boundaries.',
    adapter_type: 'HOST_DISPATCH',
  },
  CREDENTIAL_ACCESS_INVESTIGATION: {
    title: 'Credential File Access Investigation',
    playbook_ids: ['LINUX.FILE.METADATA', 'LINUX.FILE.ACCESS_HISTORY'],
    description: 'Assess unauthorized access to credential and key material.',
    adapter_type: 'HOST_DISPATCH',
  },
  EVIDENCE_INTEGRITY_INVESTIGATION: {
    title: 'Evidence Integrity & Chain Recomputation',
    playbook_ids: ['CLOUD.EVIDENCE.CHAIN_RECOMPUTE'],
    description: 'Review Cloud-received evidence links. Full chain recomputation requires the complete original ledger segment and canonical record encoding.',
    adapter_type: 'CLOUD_LOCAL',
  },
  SENSOR_HEALTH_INVESTIGATION: {
    title: 'Sensor Continuity & Observability Audit',
    playbook_ids: ['CLOUD.RUNTIME.OBSERVABILITY_REVIEW'],
    description: 'Review sensor heartbeats, telemetry gaps, and loss counters previously reported by Runtime. This is not a live host sensor query.',
    adapter_type: 'CLOUD_LOCAL',
  },
  HOST_SENSOR_DIAGNOSTIC: {
    title: 'Live Host eBPF Sensor Probe',
    playbook_ids: ['LINUX.SENSOR.HEALTH'],
    description: 'Direct query to host Tetragon daemon for ring buffer health and live kernel metrics.',
    adapter_type: 'HOST_DISPATCH',
  },
};
