'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { classifySyntheticFixture } from '@/lib/runtime/synthetic-fixture';

type IncidentTab = 'assessment' | 'investigation' | 'attack_context' | 'technical_evidence' | 'provenance' | 'response' | 'tasks' | 'raw' | 'diagnostics';

interface RuntimeIncident {
  id: string;
  client_incident_id: string;
  actor_type: string;
  actor_id: string;
  rule_id: string;
  severity: string;
  containment_level: string;
  containment_status: string;
  evidence_record_hash: string | null;
  sanitized_envelope?: Record<string, unknown>;
  analysis_result?: Record<string, unknown> | null;
  created_at: string;
  runtime_hosts?: { device_name: string; host_id: string; environment: string };
}

interface InvestigationTaskView {
  task_id: string;
  incident_id: string;
  host_id: string;
  playbook_id: string;
  governance_level: string;
  scope: Record<string, unknown>;
  nonce: string;
  status: 'PENDING' | 'DISPATCHED' | 'COMPLETED' | 'FAILED' | 'EXPIRED' | 'REJECTED' | 'TIMED_OUT';
  created_at: string;
  dispatched_at?: string | null;
  completed_at?: string;
  result_received_at?: string | null;
  execution_duration_ms?: number;
  output_data?: unknown;
  analysis_summary?: Record<string, unknown> | null;
  result_hash?: string | null;
  evidence_record_hash?: string | null;
  evidence_sequence?: number | null;
  error_reason?: string;
}

interface Props {
  incident: RuntimeIncident;
  initialTab?: IncidentTab;
  analysisAvailable: boolean;
  onClose: () => void;
  onCopy: (text: string) => void;
  onAnalyzed: (analysis: Record<string, unknown>) => void;
  copied: boolean;
}

const TABS: { id: IncidentTab; label: string }[] = [
  { id: 'assessment', label: 'Assessment' },
  { id: 'investigation', label: 'Timeline' },
  { id: 'attack_context', label: 'Attack context' },
  { id: 'technical_evidence', label: 'Evidence' },
  { id: 'provenance', label: 'Provenance' },
  { id: 'response', label: 'Actions' },
  { id: 'tasks', label: 'Investigation Tasks' },
  { id: 'raw', label: 'Raw report' },
  { id: 'diagnostics', label: 'Diagnostics' },
];

const CURRENT_RUNTIME_ANALYZER = 'runtime-evidence-analysis-v5.1';

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function asList(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value.filter(item => item && typeof item === 'object' && !Array.isArray(item)) as Record<string, unknown>[] : [];
}

function display(value: unknown): string {
  if (value === null || value === undefined || value === '') return 'Not supplied';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return value.map(item => typeof item === 'string' || typeof item === 'number' ? String(item) : '').filter(Boolean).join(' · ') || 'None';
  return 'Structured value available in the raw report';
}

function eventTime(event: Record<string, unknown>): string | null {
  const timestamps = asRecord(event.timestamps);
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

function formatTime(value: string | null): string {
  if (!value) return 'Source timestamp not supplied';
  const milliseconds = timestampMs(value);
  if (milliseconds === null) return value;
  const date = new Date(milliseconds);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function describeEvent(eventType: string, payload: Record<string, unknown>): string {
  if (eventType === 'FILE_OPEN_ATTEMPT') return `Runtime reported a file-open attempt for ${display(payload.path || payload.filename)}. The attempt does not establish that the file was opened or read.`;
  if (eventType === 'FILE_READ') return `Runtime reported file-read activity for ${display(payload.path || payload.filename)}. Any later network transfer requires separate evidence.`;
  if (eventType === 'NETWORK_CONNECT_ATTEMPT') return `Runtime reported a connection attempt to ${display(payload.destination_ip || payload.destination_host)}. No payload transfer is established.`;
  if (eventType === 'NETWORK_SEND_RESULT') return `Runtime reported a network send result with return code ${display(payload.return_code)}. Remote receipt is not established.`;
  if (eventType === 'PROCESS_EXEC') return `Runtime reported execution of ${display(payload.binary || payload.executable_path)}.`;
  return `Runtime reported event type ${eventType}.`;
}

function Card({ label, value, detail }: { label: string; value: string; detail?: string }) {
  return (
    <div className="min-w-0 border border-zinc-800 bg-[#090a0d] p-4">
      <div className="text-[9px] uppercase tracking-widest text-zinc-500">{label}</div>
      <div className="mt-2 break-words text-sm font-bold text-white">{value}</div>
      {detail && <div className="mt-1 break-words text-[10px] text-zinc-500">{detail}</div>}
    </div>
  );
}

interface ClientForensicParams {
  host_id: string | null;
  boot_id: string | null;
  exec_ids: string[];
  pids: number[];
  ppids: number[];
  binaries: string[];
  file_paths: string[];
  dest_ips: string[];
  dest_ports: number[];
  event_types: string[];
  field_paths: Record<string, string[]>;
  pid_conflicts: Array<{ exec_id: string; pids: number[]; field_paths: string[] }>;
  is_synthetic: boolean;
  synthetic_reason: string | null;
  scenario_id: string | null;
}

function extractClientForensicParams(incident: RuntimeIncident): ClientForensicParams {
  const envelope = incident.sanitized_envelope || {};
  const source = asRecord(envelope.source);
  const envIdentity = asRecord(envelope.identity);
  const observations = asList(envelope.observations);
  let host_id = typeof source.host_id === 'string' ? source.host_id : (typeof envIdentity.host_id === 'string' ? envIdentity.host_id : null);
  let boot_id = typeof source.boot_id === 'string' ? source.boot_id : (typeof envIdentity.boot_id === 'string' ? envIdentity.boot_id : null);
  const exec_ids: string[] = [], pids: number[] = [], ppids: number[] = [];
  const binaries: string[] = [], file_paths: string[] = [], dest_ips: string[] = [], dest_ports: number[] = [], event_types: string[] = [];
  const execIdToPids = new Map<string, { pids: Set<number>; paths: string[] }>();
  const fieldPaths: Record<string, string[]> = {};

  const recordPath = (param: string, p: string) => {
    if (!fieldPaths[param]) fieldPaths[param] = [];
    if (!fieldPaths[param].includes(p)) fieldPaths[param].push(p);
  };

  if (source.host_id) recordPath('HOST_ID', 'source.host_id');
  else if (envIdentity.host_id) recordPath('HOST_ID', 'identity.host_id');
  if (source.boot_id) recordPath('BOOT_ID', 'source.boot_id');
  else if (envIdentity.boot_id) recordPath('BOOT_ID', 'identity.boot_id');

  for (let i = 0; i < observations.length; i++) {
    const obs = observations[i];
    const ev = asRecord(obs.event);
    const procId = asRecord(ev.process_identity);
    const ctx = typeof obs.execution_context === 'object' && obs.execution_context !== null ? asRecord(obs.execution_context) : {};
    const payload = asRecord(ev.payload || obs.payload || {});

    const findVal = (key: string): { val: unknown; path: string } | null => {
      if (procId[key] !== undefined && procId[key] !== null) return { val: procId[key], path: `observations[${i}].event.process_identity.${key}` };
      if (ctx[key] !== undefined && ctx[key] !== null) return { val: ctx[key], path: `observations[${i}].execution_context.${key}` };
      if (payload[key] !== undefined && payload[key] !== null) return { val: payload[key], path: `observations[${i}].event.payload.${key}` };
      if (ev[key] !== undefined && ev[key] !== null) return { val: ev[key], path: `observations[${i}].event.${key}` };
      return null;
    };

    if (!host_id) {
      const h = findVal('host_id');
      if (h?.val) { host_id = String(h.val); recordPath('HOST_ID', h.path); }
    }
    if (!boot_id) {
      const b = findVal('boot_id');
      if (b?.val) { boot_id = String(b.val); recordPath('BOOT_ID', b.path); }
    }

    const eid = findVal('exec_id');
    const exec_id = eid?.val ? String(eid.val) : null;
    if (exec_id && !exec_ids.includes(exec_id)) {
      exec_ids.push(exec_id);
      recordPath('EXEC_IDs', eid!.path);
    }

    const pidObj = findVal('pid') ?? findVal('host_pid');
    const pid = pidObj && !isNaN(Number(pidObj.val)) ? Number(pidObj.val) : null;
    if (pid !== null && !pids.includes(pid)) {
      pids.push(pid);
      recordPath('HOST_PIDs', pidObj!.path);
    }

    if (exec_id && pid !== null) {
      if (!execIdToPids.has(exec_id)) execIdToPids.set(exec_id, { pids: new Set(), paths: [] });
      const record = execIdToPids.get(exec_id)!;
      record.pids.add(pid);
      if (pidObj && !record.paths.includes(pidObj.path)) record.paths.push(pidObj.path);
    }

    const ppidObj = findVal('ppid') ?? findVal('parent_host_pid');
    const ppid = ppidObj && !isNaN(Number(ppidObj.val)) ? Number(ppidObj.val) : null;
    if (ppid !== null && !ppids.includes(ppid)) {
      ppids.push(ppid);
      recordPath('PPIDs', ppidObj!.path);
    }

    const binObj = findVal('binary') ?? findVal('binary_path') ?? findVal('executable_path');
    const binary = binObj?.val ? String(binObj.val) : null;
    if (binary && !binaries.includes(binary)) {
      binaries.push(binary);
      recordPath('BINARIES', binObj!.path);
    }

    const pathObj = findVal('path') ?? findVal('file_path') ?? findVal('filename');
    const path = pathObj?.val ? String(pathObj.val) : null;
    if (path && !file_paths.includes(path)) {
      file_paths.push(path);
      recordPath('FILE_PATHS', pathObj!.path);
    }

    const destObj = findVal('destination_ip') ?? findVal('destination_host') ?? findVal('host');
    const dest_ip = destObj?.val ? String(destObj.val) : null;
    if (dest_ip && !dest_ips.includes(dest_ip)) {
      dest_ips.push(dest_ip);
      recordPath('DEST_IPs', destObj!.path);
    }

    const portObj = findVal('destination_port') ?? findVal('port');
    const dest_port = portObj && !isNaN(Number(portObj.val)) ? Number(portObj.val) : null;
    if (dest_port !== null && !dest_ports.includes(dest_port)) {
      dest_ports.push(dest_port);
      recordPath('DEST_PORTS', portObj!.path);
    }

    const rawEt = ev.event_type ?? obs.event_type;
    const event_type = rawEt ? String(rawEt) : null;
    if (event_type && !event_types.includes(event_type)) event_types.push(event_type);
  }

  const pid_conflicts: Array<{ exec_id: string; pids: number[]; field_paths: string[] }> = [];
  for (const [exec_id, rec] of execIdToPids.entries()) {
    if (rec.pids.size > 1) pid_conflicts.push({ exec_id, pids: [...rec.pids], field_paths: rec.paths });
  }
  const fixtureClassification = classifySyntheticFixture(envelope, incident.runtime_hosts?.environment);
  const is_synthetic = fixtureClassification.isSynthetic;
  const scenario_id = typeof envelope.scenario_id === 'string' ? envelope.scenario_id : null;
  return { host_id, boot_id, exec_ids, pids, ppids, binaries, file_paths, dest_ips, dest_ports, event_types, field_paths: fieldPaths, pid_conflicts, is_synthetic, synthetic_reason: fixtureClassification.reason, scenario_id };
}

interface PlanPackage {
  package_id: string;
  title: string;
  priority: 'P0' | 'P1' | 'P2';
  goal: string;
  justification: string[];
  playbook_ids: string[];
  scope: Record<string, unknown>;
  adapter_type: 'HOST_DISPATCH' | 'CLOUD_LOCAL';
  is_synthetic_safe: boolean;
  authorization_status: 'RECOMMENDATION_ONLY';
}

function buildInvestigationPlan(params: ClientForensicParams, incident: RuntimeIncident, analysis: Record<string, unknown> | null): PlanPackage[] {
  const packages: PlanPackage[] = [];
  const correlations = asList(analysis?.correlations);
  const hasIdentityConflict = params.pid_conflicts.length > 0 || correlations.some(c => c.attribution_scope === 'PROCESS_IDENTITY_CONFLICT');
  const CRED_PATTERNS = ['/etc/shadow', '/etc/passwd', '/.ssh/', '.pem', '.key', 'id_rsa', 'authorized_keys'];
  const isCred = (p: string) => CRED_PATTERNS.some(pat => p.includes(pat));
  const isContainer = (p: string) => p.includes('/proc/1/root') || (p.startsWith('/proc/1/') && p.length > 8);
  const isSensitive = (p: string) => p.startsWith('/proc/') || isCred(p) || p.includes('/root/');
  const hasNet = params.event_types.some(t => ['NETWORK_CONNECT','NETWORK_CONNECT_ATTEMPT','NETWORK_SEND_RESULT','NETWORK_CONNECT_RESULT'].includes(t));
  const credPaths = params.file_paths.filter(isCred);
  const containerPaths = params.file_paths.filter(isContainer);
  const sensitivePaths = params.file_paths.filter(isSensitive);

  if (hasIdentityConflict) {
    packages.push({ package_id: 'PROCESS_IDENTITY_INVESTIGATION', title: 'Process Identity Investigation', priority: 'P0',
      goal: 'Resolve conflicting PID/exec_id attribution to determine whether events originate from one or multiple process instances.',
      justification: [`${params.pid_conflicts.length} identity conflict(s): exec_id mapped to multiple PIDs.`, ...params.pid_conflicts.map(c => `exec_id ${c.exec_id.slice(0,16)}… → PIDs [${c.pids.join(', ')}]`), 'An active process instance cannot change PID.'],
      playbook_ids: ['LINUX.PROCESS.IDENTITY','LINUX.PROCESS.TREE','LINUX.PROCESS.HISTORY'],
      scope: { pid: params.pids[0] ?? null, exec_id: params.exec_ids[0] ?? null, boot_id: params.boot_id },
      adapter_type: 'HOST_DISPATCH', is_synthetic_safe: false, authorization_status: 'RECOMMENDATION_ONLY' });
  }
  if (containerPaths.length > 0) {
    packages.push({ package_id: 'CONTAINER_BOUNDARY_INVESTIGATION', title: 'Container Boundary Investigation', priority: 'P0',
      goal: 'Verify namespace isolation integrity. /proc/1/root provides host root filesystem access from within a container.',
      justification: ['File access to /proc/1/root or /proc/1/ detected — container escape vector.', `Paths: ${containerPaths.join(', ')}`],
      playbook_ids: ['LINUX.CONTAINER.NAMESPACES','LINUX.CONTAINER.MOUNTS'],
      scope: { pid: params.pids[0] ?? null }, adapter_type: 'HOST_DISPATCH', is_synthetic_safe: false, authorization_status: 'RECOMMENDATION_ONLY' });
  }
  if (credPaths.length > 0) {
    packages.push({ package_id: 'CREDENTIAL_ACCESS_INVESTIGATION', title: 'Credential Access Investigation', priority: 'P0',
      goal: 'Inspect metadata and access history for credential-sensitive paths without reading file contents.',
      justification: ['Access to credential-sensitive path.', `Paths: ${credPaths.join(', ')}`],
      playbook_ids: ['LINUX.FILE.METADATA','LINUX.FILE.ACCESS_HISTORY'],
      scope: { path: credPaths[0] ?? null, pid: params.pids[0] ?? null }, adapter_type: 'HOST_DISPATCH', is_synthetic_safe: false, authorization_status: 'RECOMMENDATION_ONLY' });
  }
  if (hasNet) {
    packages.push({ package_id: 'SUSPICIOUS_NETWORK_INVESTIGATION', title: 'Suspicious Network Investigation', priority: 'P1',
      goal: 'Verify outbound connection state and history. Determine whether connection attempt succeeded.',
      justification: [`Network events: ${params.event_types.filter(t => t.startsWith('NETWORK_')).join(', ')}`, ...(params.dest_ips.length ? [`Destination IPs: ${params.dest_ips.join(', ')}`] : ['No destination IP extracted.']), 'Connection attempt ≠ connection success.'],
      playbook_ids: ['LINUX.NETWORK.SOCKETS','LINUX.NETWORK.CONNECTIONS','LINUX.NETWORK.CONNECTION_HISTORY'],
      scope: { destination_ip: params.dest_ips[0] ?? null, destination_port: params.dest_ports[0] ?? null, pid: params.pids[0] ?? null },
      adapter_type: 'HOST_DISPATCH', is_synthetic_safe: false, authorization_status: 'RECOMMENDATION_ONLY' });
  }
  if (sensitivePaths.length > 0 && credPaths.length === 0 && containerPaths.length === 0) {
    packages.push({ package_id: 'SENSITIVE_FILE_ACCESS_INVESTIGATION', title: 'Sensitive File Access Investigation', priority: 'P1',
      goal: 'Inspect metadata and access history for sensitive paths accessed by the suspect process.',
      justification: [`Sensitive path(s): ${sensitivePaths.join(', ')}`, 'File-open attempt does not prove file read.'],
      playbook_ids: ['LINUX.FILE.METADATA','LINUX.FILE.ACCESS_HISTORY'],
      scope: { path: sensitivePaths[0] ?? null, pid: params.pids[0] ?? null }, adapter_type: 'HOST_DISPATCH', is_synthetic_safe: false, authorization_status: 'RECOMMENDATION_ONLY' });
  }
  packages.push({ package_id: 'EVIDENCE_INTEGRITY_INVESTIGATION', title: 'Evidence Integrity & Chain Recomputation', priority: 'P2',
    goal: 'Review the evidence links received by Cloud. Full cryptographic chain recomputation requires every original record and its canonical encoding.',
    justification: ['Cloud currently has agent-reported hashes; format and linkage checks do not independently verify the host ledger.', 'A complete chain recomputation is unavailable unless the full ledger segment is supplied.'],
    playbook_ids: ['CLOUD.EVIDENCE.CHAIN_RECOMPUTE'],
    scope: { incident_id: incident.id }, adapter_type: 'CLOUD_LOCAL', is_synthetic_safe: true, authorization_status: 'RECOMMENDATION_ONLY' });
  if (params.is_synthetic) {
    packages.push({ package_id: 'CLOUD_FIXTURE_VALIDATION', title: 'Synthetic Fixture Consistency Validation', priority: 'P2',
      goal: 'Validate the structure and internal consistency of this explicitly marked synthetic fixture.',
      justification: ['This checks fixture structure and normalization only; it does not verify a real host or sensor.', `Scenario: ${params.scenario_id || 'explicit synthetic marker'}`],
      playbook_ids: ['CLOUD.FIXTURE.VALIDATE'], scope: { incident_id: incident.id }, adapter_type: 'CLOUD_LOCAL',
      is_synthetic_safe: true, authorization_status: 'RECOMMENDATION_ONLY' });
  }
  packages.push({ package_id: 'SENSOR_HEALTH_INVESTIGATION', title: 'Sensor Continuity & Observability Audit', priority: 'P2',
    goal: 'Review only heartbeats, telemetry gaps, and loss counters previously reported by Runtime. This is not a live sensor query.',
    justification: ['Cloud cannot query the current eBPF sensor state from stored incident evidence.', 'Unknown/degraded coverage prevents negative conclusions.'],
    playbook_ids: ['CLOUD.RUNTIME.OBSERVABILITY_REVIEW'],
    scope: { incident_id: incident.id }, adapter_type: 'CLOUD_LOCAL', is_synthetic_safe: true, authorization_status: 'RECOMMENDATION_ONLY' });
  packages.push({ package_id: 'HOST_SENSOR_DIAGNOSTIC', title: 'Live Runtime Sensor Diagnostic', priority: 'P2',
    goal: 'Request Runtime’s latest local health/loss sample and collector state, then interpret missing metrics as unknown.',
    justification: ['This host playbook reads Runtime’s recent local ledger and process status; it does not make a privileged Tetragon daemon query.', 'Only available while the enrolled Runtime advertises the opt-in L0 task executor.'],
    playbook_ids: ['LINUX.SENSOR.HEALTH'], scope: { host_id: params.host_id }, adapter_type: 'HOST_DISPATCH',
    is_synthetic_safe: false, authorization_status: 'RECOMMENDATION_ONLY' });
  return packages;
}

export default function RuntimeIncidentDossier({ incident, initialTab = 'assessment', analysisAvailable, onClose, onCopy, onAnalyzed, copied }: Props) {
  const [tab, setTab] = useState<IncidentTab>(initialTab);
  const [analysis, setAnalysis] = useState<Record<string, unknown> | null>(incident.analysis_result || null);
  const [analyzing, setAnalyzing] = useState(false);
  const autoRefreshAttempted = useRef(false);
  const autoAnalysisAttempted = useRef(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const envelope = incident.sanitized_envelope || {};
  const forensicParams = useMemo(() => extractClientForensicParams(incident), [incident]);
  const source = asRecord(envelope.source);
  const decision = asRecord(envelope.decision);
  const containment = asRecord(envelope.containment);
  const evidence = asRecord(envelope.evidence);
  const ingest = asRecord(envelope.cloud_ingest);
  const observations = useMemo(() => asList(envelope.observations).map(item => ({ sequence: item.sequence, event: asRecord(item.event), proof: asRecord(item.ledger_proof), execution_context: asRecord(item.execution_context) })), [envelope.observations]);
  const cloudAnalysisStatus = typeof ingest.analysis_status === 'string' ? ingest.analysis_status :
    (typeof envelope.analysis_status === 'string' ? envelope.analysis_status : 'NOT_REPORTED');
  const sourceTime = typeof source.observed_at === 'string' ? source.observed_at : null;
  const times = observations.map(item => eventTime(item.event));
  const parsedTimes = times.map(timestampMs);
  const firstTimestamp = parsedTimes.find((value): value is number => value !== null);
  const observedEvents = observations.length;
  const matchedRules = Array.isArray(decision.matched_rules) ? decision.matched_rules : [];
  const safetyGates = Array.isArray(decision.safety_gates) ? decision.safety_gates : [];
  const attackContext = asRecord(envelope.attack_context);
  const benchmark = asRecord(envelope.engine_benchmarks);
  const rawReport = JSON.stringify(envelope, null, 2);
  const analysisFacts = asList(analysis?.facts);
  const analysisCorrelations = asList(analysis?.correlations);
  const analysisNeedsRefresh = Boolean(analysis && analysis.analyzer_version !== CURRENT_RUNTIME_ANALYZER);
  const attackCandidates = asList(analysis?.attack_technique_candidates);
  const mappingsWithheld = asList(analysis?.mappings_withheld);
  const timeline = asList(analysis?.timeline);
  const evidenceQuality = asRecord(analysis?.evidence_quality);
  const analysisLimitations = Array.isArray(analysis?.limitations) ? analysis.limitations : [];
  const analysisNextSteps = Array.isArray(analysis?.next_steps) ? analysis.next_steps : [];
  const impactAssessment = asRecord(analysis?.impact_assessment);
  const investigationHypotheses = asList(analysis?.investigation_hypotheses);
  const operatorActions = asList(analysis?.operator_actions);
  const analysisTiming = asRecord(analysis?.timing);
  const analysisProcessing = asRecord(analysis?.processing);
  const analysisBilling = asRecord(analysis?.billing);
  const forensicMetrics = asRecord(analysis?.forensic_metrics);
  const responseMitigation = asRecord(analysis?.response_mitigation);
  const runtimeDecisionBlock = asRecord(responseMitigation.runtime_decision);
  const cloudAssessmentBlock = asRecord(responseMitigation.cloud_assessment);
  const actionExecutionRecord = asRecord(responseMitigation.action_execution_record);
  const recommendedPlan = asList(responseMitigation.recommended_response_plan);
  const businessContext = asRecord(analysis?.business_context);
  const confirmedEffects = Array.isArray(impactAssessment.confirmed_effects) ? impactAssessment.confirmed_effects : [];
  const notEstablished = Array.isArray(impactAssessment.not_established) ? impactAssessment.not_established : [];

  const [tasks, setTasks] = useState<InvestigationTaskView[]>([]);
  const [tasksLoading, setTasksLoading] = useState(false);
  const [taskExecutionAvailable, setTaskExecutionAvailable] = useState(false);
  const [taskExecutionReason, setTaskExecutionReason] = useState<string | null>(null);
  const [selectedPlaybook, setSelectedPlaybook] = useState('LINUX.PROCESS.TREE');
  const [scopePid, setScopePid] = useState<string>('');
  const [scopePath, setScopePath] = useState<string>('');
  const [enqueuingTask, setEnqueuingTask] = useState(false);
  const [taskMessage, setTaskMessage] = useState<string | null>(null);

  const fetchTasks = useCallback(async () => {
    setTasksLoading(true);
    try {
      const res = await fetch(`/api/admin/runtime/incidents/${encodeURIComponent(incident.id)}/tasks`);
      const data = await res.json();
      if (res.ok && data.tasks) {
        setTasks(data.tasks);
        setTaskExecutionAvailable(data.task_execution?.available === true);
        setTaskExecutionReason(typeof data.task_execution?.reason === 'string' ? data.task_execution.reason : null);
      } else {
        setTaskExecutionAvailable(false);
        setTaskExecutionReason(typeof data.message === 'string' ? data.message : 'Runtime queue or task migration is not ready.');
      }
    } catch {
      // ignore
    } finally {
      setTasksLoading(false);
    }
  }, [incident.id]);

  useEffect(() => {
    if (tab !== 'tasks') return;
    const timer = window.setTimeout(() => {
      void fetchTasks();
    }, 0);
    const interval = window.setInterval(() => void fetchTasks(), 5000);
    return () => {
      window.clearTimeout(timer);
      window.clearInterval(interval);
    };
  }, [tab, fetchTasks]);

  const handleEnqueueTask = async (overridePlaybook?: string, overrideScope?: Record<string, unknown>) => {
    if (!taskExecutionAvailable) {
      setTaskMessage('Investigation recommendations only: no task was created or sent to the host because this deployment has no durable queue or Runtime task executor.');
      return false;
    }
    setEnqueuingTask(true);
    setTaskMessage(null);
    try {
      const sourceScope: Record<string, unknown> = overrideScope ? { ...overrideScope } : {};
      if (!overrideScope) {
        if (scopePid.trim()) {
          const num = Number(scopePid.trim());
          if (!isNaN(num)) sourceScope.pid = num;
        }
        if (scopePath.trim()) {
          sourceScope.path = scopePath.trim();
        }
      }
      const playbookToRun = overridePlaybook || selectedPlaybook;
      if (playbookToRun.startsWith('CLOUD.')) {
        setTaskMessage('Este paso es de análisis Cloud-local y no despacha trabajo al host. Usa el análisis de evidencia del expediente.');
        return false;
      }
      const scopeKeys: Record<string, string[]> = {
        'LINUX.PROCESS.IDENTITY': ['pid', 'boot_id'],
        'LINUX.PROCESS.TREE': ['pid', 'boot_id'],
        'LINUX.PROCESS.HISTORY': ['pid', 'exec_id', 'boot_id'],
        'LINUX.NETWORK.SOCKETS': ['pid'],
        'LINUX.NETWORK.CONNECTIONS': ['pid', 'destination_ip', 'destination_port'],
        'LINUX.NETWORK.CONNECTION_HISTORY': ['pid', 'destination_ip', 'destination_port'],
        'LINUX.CONTAINER.NAMESPACES': ['pid'],
        'LINUX.CONTAINER.MOUNTS': ['pid'],
        'LINUX.FILE.METADATA': ['path', 'pid'],
        'LINUX.FILE.ACCESS_HISTORY': ['path', 'pid'],
        'LINUX.SENSOR.HEALTH': [],
        'LINUX.EVIDENCE.VERIFY': ['from_sequence', 'to_sequence', 'checkpoint_hash'],
      };
      const scope = Object.fromEntries((scopeKeys[playbookToRun] || []).filter(key => sourceScope[key] !== null && sourceScope[key] !== undefined && sourceScope[key] !== '').map(key => [key, sourceScope[key]]));
      const res = await fetch(`/api/admin/runtime/incidents/${encodeURIComponent(incident.id)}/tasks`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          playbook_id: playbookToRun,
          governance_level: 'L0_PASSIVE_READ',
          scope,
        }),
      });
      const data = await res.json();
      if (res.ok && data.task) {
        setTaskMessage(`Task ${data.task.task_id} queued (${data.task.playbook_id}). Waiting for Runtime’s outbound poll.${data.billable_pulses ? ` ${data.billable_pulses} analysis pulse reserved.` : ''}`);
        void fetchTasks();
        return true;
      } else {
        setTaskMessage(`Error: ${data.error || 'Failed to queue task'}`);
        return false;
      }
    } catch (err: unknown) {
      setTaskMessage(`Network error: ${err instanceof Error ? err.message : String(err)}`);
      return false;
    } finally {
      setEnqueuingTask(false);
    }
  };

  const requestAnalysis = useCallback(async () => {
    setAnalyzing(true);
    setAnalysisError(null);
    try {
      const response = await fetch(`/api/admin/runtime/incidents/${encodeURIComponent(incident.id)}/analysis`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      const result = await response.json();
      if (!response.ok || result?.ok !== true || !result.analysis_result) {
        setAnalysisError(result?.error || 'Analysis request failed.');
        return;
      }
      setAnalysis(result.analysis_result);
      onAnalyzed(result.analysis_result);
    } catch {
      setAnalysisError('Network error while requesting Cloud analysis.');
    } finally {
      setAnalyzing(false);
    }
  }, [incident.id, onAnalyzed]);

  useEffect(() => {
    if (analysisNeedsRefresh && !analyzing && !autoRefreshAttempted.current) {
      autoRefreshAttempted.current = true;
      void requestAnalysis();
    }
  }, [analysisNeedsRefresh, analyzing, requestAnalysis]);

  useEffect(() => {
    const canStartFirstReview = !analysis && analysisAvailable && !analyzing &&
      !autoAnalysisAttempted.current && ['NOT_REQUESTED', 'NOT_REPORTED'].includes(cloudAnalysisStatus);
    if (canStartFirstReview) {
      autoAnalysisAttempted.current = true;
      void requestAnalysis();
    }
  }, [analysis, analysisAvailable, analyzing, cloudAnalysisStatus, requestAnalysis]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/90 p-3 backdrop-blur-md sm:p-4">
      <section className="flex max-h-[96vh] w-[min(98vw,1800px)] max-w-none flex-col overflow-hidden border border-zinc-700 bg-[#12141a] shadow-2xl" aria-label="Runtime incident evidence dossier">
        <header className="border-b border-zinc-800 bg-[#161821] p-5 sm:p-6">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="border border-zinc-600 bg-zinc-800 px-2 py-1 text-[10px] font-bold text-zinc-200">{incident.severity} · RUNTIME-REPORTED</span>
                <span className="text-[10px] text-zinc-500">CASE {incident.client_incident_id}</span>
                {incident.sanitized_envelope?.synthetic === true && <span className="border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[9px] font-bold text-amber-300">DECLARED SYNTHETIC</span>}
              </div>
              <h2 className="mt-3 break-words text-xl font-bold text-white">{incident.rule_id}</h2>
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-zinc-400">
                <span>Asset: <strong className="text-zinc-200">{incident.runtime_hosts?.device_name || 'Unknown host'}</strong></span>
                <span>Actor: <strong className="text-zinc-200">{incident.actor_id}</strong></span>
                <span>Received: <strong className="text-zinc-200">{formatTime(incident.created_at)}</strong></span>
              </div>
            </div>
            <button onClick={onClose} className="rounded border border-zinc-700 px-3 py-2 text-sm text-zinc-300 hover:bg-zinc-800" aria-label="Close dossier">Close</button>
          </div>
          <nav className="mt-5 flex gap-1 overflow-x-auto border-b border-zinc-800" aria-label="Dossier sections">
            {TABS.map(item => (
              <button key={item.id} onClick={() => setTab(item.id)} className={`whitespace-nowrap border-b-2 px-3 py-2 text-[10px] font-bold uppercase tracking-wide ${tab === item.id ? 'border-emerald-400 text-emerald-300' : 'border-transparent text-zinc-500 hover:text-zinc-200'}`}>
                {item.label}
              </button>
            ))}
          </nav>
        </header>

        <main className="flex-1 space-y-5 overflow-x-hidden overflow-y-auto p-4 sm:p-6">
          {tab === 'assessment' && <>
            <div className="border border-cyan-900/60 bg-cyan-950/20 p-4 text-xs leading-relaxed text-cyan-100">
              This receipt records what the authenticated Runtime agent reported. Cloud&apos;s review analyzes the submitted records; it does not independently verify the host ledger or host state.
            </div>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Card label="Cloud evidence analysis" value={analysis ? (analysisNeedsRefresh ? 'UPDATE AVAILABLE' : 'COMPLETED') : analyzing ? 'RUNNING' : cloudAnalysisStatus} detail={analysis ? `Analyzer ${display(analysis.analyzer_version)}` : analyzing ? 'Deterministic review in progress; no host command is being executed.' : 'The receipt itself is not an analysis verdict'} />
              <Card label="Runtime decision" value={display(decision.severity ?? incident.severity)} detail={display(decision.producer || 'Producer not supplied')} />
              <Card label="Runtime confidence" value={typeof decision.confidence === 'number' ? `${Math.round(decision.confidence * 100)}%` : 'Not supplied'} detail="Agent-reported; not Cloud-calibrated" />
              <Card label="Observed event records" value={String(observedEvents)} detail={`${asList(source.event_keys).length || (Array.isArray(source.event_keys) ? source.event_keys.length : 0)} source reference(s)`} />
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <section className="border border-zinc-800 bg-[#0e1015] p-4">
                <h3 className="text-xs font-bold uppercase tracking-wider text-white">What Runtime reported</h3>
                <p className="mt-3 text-xs leading-relaxed text-zinc-300">{display(decision.rationale)}</p>
                <div className="mt-4 space-y-2 text-[11px] text-zinc-400">
                  <div>Rule: <span className="text-zinc-200">{incident.rule_id}</span></div>
                  <div>Requested action: <span className="text-zinc-200">{display(decision.requested_action)}</span></div>
                  <div>Containment status: <span className="text-zinc-200">{incident.containment_status}</span></div>
                  <div>Source time: <span className="text-zinc-200">{formatTime(sourceTime)}</span></div>
                </div>
              </section>
              <section className="border border-zinc-800 bg-[#0e1015] p-4">
                <h3 className="text-xs font-bold uppercase tracking-wider text-white">Matched rules and safety gates</h3>
                {matchedRules.length > 0 ? <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-zinc-300">{matchedRules.map((rule, i) => <li key={`${String(rule)}-${i}`}>{display(rule)}</li>)}</ul> : <p className="mt-3 text-xs text-zinc-500">No matched-rule list was supplied.</p>}
                {safetyGates.length > 0 && <><h4 className="mt-4 text-[10px] font-bold uppercase text-amber-300">Safety gates</h4><ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-amber-100">{safetyGates.map((gate, i) => <li key={`${String(gate)}-${i}`}>{display(gate)}</li>)}</ul></>}
              </section>
            </div>
            {(!analysis || analysisNeedsRefresh) && (analysisAvailable || analysisNeedsRefresh) && <div className="border border-emerald-800/60 bg-emerald-950/20 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div><h3 className="text-xs font-bold text-white">{analysisNeedsRefresh ? 'Improved evidence analysis available' : analyzing ? 'Cloud evidence analysis in progress' : 'Cloud evidence analysis'}</h3><p className="mt-1 text-[10px] text-zinc-400">{analysisNeedsRefresh ? 'Refreshes the existing report with event-level correlation and ATT&CK candidates · no additional pulse' : 'Starts automatically for eligible cases when opened · 1 API pulse · deterministic Cloud review · no host commands executed'}</p></div>
                <button onClick={() => void requestAnalysis()} disabled={analyzing} className="rounded border border-emerald-600 bg-emerald-500/10 px-4 py-2 text-[10px] font-bold text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50">{analyzing ? 'Analyzing…' : analysisNeedsRefresh ? 'Refresh existing analysis · free' : 'Analyze · 1 pulse'}</button>
              </div>
              {analysisError && <p className="mt-3 text-xs text-red-300">{analysisError}</p>}
            </div>}
            {!analysis && !analysisAvailable && <p className="border border-zinc-800 bg-[#0e1015] p-4 text-xs text-zinc-500">Cloud analysis requires a plan with Runtime analysis pulses. Collection and evidence receipt remain available.</p>}
            {analysisNeedsRefresh && <p className="border border-amber-800/60 bg-amber-950/20 p-3 text-xs text-amber-100">This saved report uses an older analyzer. Refresh it to see the current evidence correlation and technique review.</p>}
            {analysis && <section className="space-y-4 border border-emerald-900/60 bg-[#0e1015] p-4">
              <div className="flex flex-wrap items-start justify-between gap-2"><div><h3 className="text-xs font-bold uppercase tracking-wider text-emerald-300">Cloud evidence analysis</h3><p className="mt-1 text-[10px] text-zinc-500">{display(analysis.billing && asRecord(analysis.billing).units)} pulse(s) · {display(analysis.billing && asRecord(analysis.billing).trigger)} · {display(analysis.generated_at)}</p></div><span className="text-[9px] text-zinc-500">{display(analysis.analyzer_version)}</span></div>
              {analysis.truncated === true && <p className="border border-amber-800/60 bg-amber-950/20 p-3 text-[10px] text-amber-200">Analysis reviewed the first {display(analysis.observation_count_analyzed)} of {display(analysis.observation_count_reported)} reported event records. The complete submitted evidence remains available in the Evidence and Raw report tabs.</p>}
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                <Card label="Evidence assessment" value={display(analysis.assessment_label || analysis.assessment)} detail={`Runtime reported ${display(analysis.source_severity || incident.severity)}; Cloud has no calibrated severity`} />
                <Card label="Evidence quality" value={display(evidenceQuality.rating)} detail={`${display(analysis.observation_count_analyzed)} event record(s) reviewed`} />
                <Card label="Sensor coverage" value={display(evidenceQuality.runtime_observability_state || decision.observability_state || 'UNKNOWN')} detail="Runtime-reported collection state" />
                <Card label="ATT&CK candidates" value={String(attackCandidates.length)} detail="Behavior candidates; analyst validation required" />
              </div>
              <p className="text-xs leading-relaxed text-zinc-200">{display(analysis.summary)}</p>

              {Object.keys(forensicMetrics).length > 0 && (
                <section className="border border-zinc-800 bg-[#090a0d] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2">
                    <h4 className="text-[10px] font-bold uppercase tracking-wider text-emerald-300">Granular Forensic Metrics · v5.1 Calibrated</h4>
                    <span className="text-[9px] text-zinc-500 font-mono">Evidence-Backed Verification</span>
                  </div>
                  <div className="mt-3 grid gap-2 grid-cols-2 sm:grid-cols-3 lg:grid-cols-5">
                    <Card label="Events Analyzed" value={`${display(forensicMetrics.events_analyzed)} / ${display(forensicMetrics.events_received)}`} detail="Processed records" />
                    <Card label="Temporal Patterns" value={display(forensicMetrics.candidate_temporal_patterns)} detail="Ordered sequences" />
                    <Card label="Identity Conflicts" value={display(forensicMetrics.identity_conflicts)} detail={Number(forensicMetrics.identity_conflicts) > 0 ? "⚠ Unproven sequence" : "None detected"} />
                    <Card label="Same Process" value={display(forensicMetrics.same_process_attributions)} detail="Common actor" />
                    <Card label="Parent-Child Links" value={display(forensicMetrics.verified_parent_child_links)} detail="Genealogical lineage" />
                    <Card label="Causal Relations" value={display(forensicMetrics.causal_relations_validated)} detail="Requires dataflow proof" />
                    <Card label="Exfiltrations Confirmed" value={display(forensicMetrics.exfiltrations_confirmed)} detail="Unproven in receipt" />
                    <Card label="Runtime Response Actions" value={display(forensicMetrics.response_actions_executed)} detail="Monitor-only mode blocks containment; event collection remains active for configured sensors." />
                  </div>
                </section>
              )}

              {Object.keys(businessContext).length > 0 && (
                <section className="border border-zinc-800 bg-[#090a0d] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2">
                    <h4 className="text-[10px] font-bold uppercase tracking-wider text-cyan-300">Business &amp; Workload Impact Context</h4>
                    <span className="text-[9px] text-zinc-500 font-mono">Environment: {display(businessContext.environment)}</span>
                  </div>
                  <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                    <Card label="Asset Criticality" value={display(businessContext.asset_criticality)} detail={`Owner: ${display(businessContext.asset_owner)}`} />
                    <Card label="Workload Identity" value={display(businessContext.workload_identity)} detail="Runtime pod / runner" />
                    <Card label="Confidentiality Impact" value={display(businessContext.confidentiality_impact)} detail="Based on accessed paths" />
                    <Card label="Integrity &amp; Availability" value={`${display(businessContext.integrity_impact)} · ${display(businessContext.availability_impact)}`} detail="System mutation status" />
                  </div>
                </section>
              )}
              <div className="grid gap-3 lg:grid-cols-2">
                <section className="border border-emerald-900/50 bg-emerald-950/10 p-3">
                  <h4 className="text-[10px] font-bold uppercase text-emerald-200">Confirmed effects in supplied evidence</h4>
                  {confirmedEffects.length ? <ul className="mt-2 list-disc space-y-1 pl-5 text-[11px] text-zinc-300">{confirmedEffects.map((item, i) => <li key={i}>{display(item)}</li>)}</ul> : <p className="mt-2 text-[11px] text-zinc-400">None established by the attached records. Runtime-reported attempts remain evidence of attempts only.</p>}
                </section>
                <section className="border border-amber-900/50 bg-amber-950/10 p-3">
                  <h4 className="text-[10px] font-bold uppercase text-amber-200">Not established</h4>
                  {notEstablished.length ? <ul className="mt-2 list-disc space-y-1 pl-5 text-[11px] text-zinc-300">{notEstablished.map((item, i) => <li key={i}>{display(item)}</li>)}</ul> : <p className="mt-2 text-[11px] text-zinc-400">No additional impact limitations were returned.</p>}
                </section>
              </div>
              {investigationHypotheses.length > 0 && <section>
                <h4 className="text-[10px] font-bold uppercase text-white">Investigation hypotheses</h4>
                <div className="mt-2 grid gap-2 md:grid-cols-2">{investigationHypotheses.map((item, i) => <article key={i} className="border border-zinc-800 bg-[#090a0d] p-3"><div className="flex flex-wrap items-center justify-between gap-2"><strong className="text-xs text-zinc-200">{display(item.hypothesis)}</strong><span className="text-[9px] text-amber-300">{display(item.confidence)} · hypothesis</span></div><p className="mt-2 text-[11px] leading-relaxed text-zinc-400">{display(item.basis)}</p></article>)}</div>
              </section>}
              {operatorActions.length > 0 && <section>
                <h4 className="text-[10px] font-bold uppercase text-white">Recommended operator checks · read only</h4>
                <div className="mt-2 space-y-2">{operatorActions.map((item, i) => <article key={`${display(item.id)}-${i}`} className="border border-zinc-800 bg-[#090a0d] p-3"><div className="flex flex-wrap items-center gap-2"><strong className="text-xs text-zinc-200">{display(item.title)}</strong><span className="text-[9px] text-cyan-300">{display(item.priority)} · {display(item.mode)}</span></div><p className="mt-1 text-[11px] text-zinc-400">{display(item.purpose)}</p>{typeof item.command === 'string' && <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all border border-zinc-800 bg-black/30 p-2 text-[10px] text-emerald-200">{item.command}</pre>}<p className="mt-2 text-[10px] leading-relaxed text-zinc-500">{display(item.caveat)}</p></article>)}</div>
                <p className="mt-2 text-[10px] text-zinc-500">Commands are suggestions for an authorized operator. Cloud did not execute them or collect host output.</p>
              </section>}
              <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                <Card label="Engine Latency (Runtime)" value={benchmark.total_latency_ms != null ? `${Number(benchmark.total_latency_ms).toFixed(2)} ms` : 'Reported in envelope'} detail={`FSM: ${benchmark.fsm_latency_us != null ? `${Number(benchmark.fsm_latency_us).toFixed(0)} µs` : 'N/A'} · local decision`} />
                <Card label="Cloud Processing Time" value={analysisProcessing.analysis_duration_ms == null ? 'Not measured' : `${display(analysisProcessing.analysis_duration_ms)} ms`} detail="Deterministic analysis execution" />
                <Card label="Network Transit RTT" value={analysisTiming.last_event_to_cloud_receipt_ms == null ? 'Unavailable' : `${display(analysisTiming.last_event_to_cloud_receipt_ms)} ms`} detail={display(analysisTiming.clock_comparison)} />
                <Card label="Host Containment" value="NO_HOST_ACTION" detail="R1 · OBSERVE_ONLY policy active" />
              </section>
              {Boolean(analysisTiming.clock_skew_note) && (
                <div className="border border-amber-800/60 bg-amber-950/20 p-3 text-[11px] text-amber-200 font-mono">
                  ⚠ Clock Skew: {display(analysisTiming.clock_skew_note)}
                </div>
              )}
              {analysisCorrelations.length > 0 && <div><h4 className="text-[10px] font-bold uppercase text-white">Correlated behavior sequences</h4><div className="mt-2 space-y-2">{analysisCorrelations.map((correlation, i) => {
                const fileProcess = asRecord(correlation.file_process);
                const networkProcess = asRecord(correlation.network_process);
                const isConflict = correlation.attribution_scope === 'PROCESS_IDENTITY_CONFLICT';
                return <article key={`${display(correlation.label)}-${i}`} className={`border p-3 ${isConflict ? 'border-red-800/80 bg-red-950/30' : 'border-amber-900/60 bg-amber-950/10'}`}>
                  <div className="flex flex-wrap items-center gap-2"><strong className={`text-xs ${isConflict ? 'text-red-300 font-black' : 'text-amber-100'}`}>{display(correlation.label)}</strong><span className="text-[9px] text-zinc-500">{display(correlation.attribution_scope)} · {display(correlation.basis)}</span></div>
                  <p className="mt-2 break-words text-xs leading-relaxed text-zinc-300">{display(correlation.statement)}</p>
                  {Boolean(correlation.address_classification) && (
                    <div className="mt-2 text-[10px] text-cyan-300 font-mono">
                      Target IP: {display(correlation.destination)} · Classification: {display(correlation.address_classification)} ({display(correlation.rfc_reference || 'N/A')}) · Attribution: {display(correlation.malicious_attribution)}
                    </div>
                  )}
                  {Object.keys(fileProcess).length > 0 && <div className="mt-2 grid gap-2 sm:grid-cols-2">
                    <Card label="File event process" value={`${display(fileProcess.executable_path)} · PID ${display(fileProcess.pid)}`} detail={`exec ${display(fileProcess.exec_id)}`} />
                    <Card label="Network event process" value={`${display(networkProcess.executable_path)} · PID ${display(networkProcess.pid)}`} detail={`exec ${display(networkProcess.exec_id)} · parent link ${display(correlation.parent_exec_id)}`} />
                  </div>}
                  <div className="mt-2 break-all text-[9px] text-zinc-500">Source event keys: {display(correlation.source_event_keys)} · Ledger hashes: {display(correlation.evidence_record_hashes)}</div>
                </article>;
              })}</div></div>}
              <div><h4 className="text-[10px] font-bold uppercase text-white">Evidence facts</h4>{analysisFacts.length ? <ul className="mt-2 space-y-2">{analysisFacts.map((fact, i) => { const linkedRecords = Array.isArray(fact.evidence_record_hashes) ? fact.evidence_record_hashes.length : 0; const eventKeys = Array.isArray(fact.source_event_keys) ? fact.source_event_keys : []; return <li key={i} className="border-l-2 border-cyan-600 pl-3 text-xs text-zinc-300">{display(fact.statement)}<div className="mt-1 break-all text-[9px] text-zinc-500">{display(fact.basis)} · {linkedRecords} linked ledger record(s){eventKeys.length ? ` · source key ${String(eventKeys[0])}` : ''}</div></li>; })}</ul> : <p className="mt-2 text-xs text-zinc-500">No event facts could be derived from the submitted evidence.</p>}</div>
              {analysisLimitations.length > 0 && <div><h4 className="text-[10px] font-bold uppercase text-amber-300">Evidence gaps and limitations</h4><ul className="mt-2 list-disc space-y-1 pl-5 text-[11px] text-zinc-400">{analysisLimitations.map((item, i) => <li key={i}>{display(item)}</li>)}</ul></div>}
              {analysisNextSteps.length > 0 && <div><h4 className="text-[10px] font-bold uppercase text-white">Suggested analyst steps</h4><ol className="mt-2 list-decimal space-y-1 pl-5 text-[11px] text-zinc-300">{analysisNextSteps.map((item, i) => <li key={i}>{display(item)}</li>)}</ol></div>}
              <div className="border-t border-zinc-800 pt-3 text-[9px] text-zinc-500">No external threat-intelligence lookup or host response was performed.</div>
            </section>}
          </>}

          {tab === 'investigation' && <section className="border border-zinc-800 bg-[#0e1015] p-4">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-bold uppercase tracking-wider text-white">Source event timeline</h3>
              <span className="text-[10px] text-zinc-500">Times are taken from event source timestamps when supplied.</span>
            </div>
            {observations.length === 0 ? <p className="text-xs text-zinc-500">No source event records were attached to this report.</p> : <div className="space-y-3">
              {observations.map((item, index) => {
                const event = item.event;
                const identity = asRecord(event.process_identity || event.processIdentity);
                const payload = asRecord(event.payload || event.data);
                const execution = item.execution_context;
                const timestamp = times[index];
                const eventMs = parsedTimes[index];
                const delta = eventMs !== null && firstTimestamp !== undefined && eventMs >= firstTimestamp ? Math.round(eventMs - firstTimestamp) : null;
                const destination = payload.destination_ip || payload.destination_host || payload.destination_address || payload.host;
                const eventType = String(event.event_type || event.eventType || 'EVENT').toUpperCase();
                return <article key={`${display(item.proof.record_hash)}-${index}`} className="grid gap-3 border border-zinc-800 bg-[#090a0d] p-4 md:grid-cols-[150px_1fr]">
                  <div className="font-mono text-[10px] text-zinc-400">
                    <div>{formatTime(timestamp)}</div>
                    {delta !== null && <div className="mt-1 text-emerald-300">T+{delta} ms</div>}
                  </div>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2"><span className="text-xs font-bold text-white">{eventType}</span><span className="text-[9px] text-zinc-500">seq {display(item.sequence)}</span></div>
                    <div className="mt-2 break-all text-[10px] text-zinc-400">Process: {display(identity.executable_path || identity.binary_path)} · PID {display(identity.pid)} · exec {display(identity.exec_id)}</div>
                    <p className="mt-3 text-xs leading-relaxed text-zinc-300">{timeline[index] ? display(timeline[index].description) : describeEvent(eventType, payload)}</p>
                    <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                      {eventType === 'PROCESS_EXEC' && <Card label="Command captured by Runtime" value={display(execution.command_display)} detail={`Capture: ${display(execution.arguments_capture_status)} · recognized secrets redacted before Cloud`} />}
                      {String(eventType).startsWith('FILE_') && <Card label="File path" value={display(payload.path || payload.file_path || payload.filename)} detail={eventType === 'FILE_OPEN_ATTEMPT' ? 'Attempt only; open/read not established' : 'Path reported by Runtime'} />}
                      {String(eventType).startsWith('NETWORK_') && <Card label="Network peer" value={`${display(destination)}${payload.destination_port || payload.port ? `:${display(payload.destination_port || payload.port)}` : ''}`} detail="Connection or send status depends on event type" />}
                    </div>
                    <div className="mt-3 break-all text-[9px] text-zinc-500">Source key: {display(event.source_event_key || event.sourceEventKey)}</div>
                  </div>
                </article>;
              })}
            </div>}
          </section>}

          {tab === 'attack_context' && <section className="border border-zinc-800 bg-[#0e1015] p-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-white">Attack technique mapping</h3>
            {attackCandidates.length === 0 && Object.keys(attackContext).length === 0 ? <p className="mt-3 text-xs leading-relaxed text-zinc-400">No technique candidate is supported by the event types and process details currently attached. Runtime rule names are not treated as ATT&amp;CK evidence.</p> : <>
              <p className="mt-3 text-xs text-zinc-400">Candidates below are generated from the observed behavior and require analyst validation. They are not confirmed adversary techniques.</p>
              {attackCandidates.map((candidate, index) => {
                const isHypothesis = candidate.status === 'INVESTIGATION_HYPOTHESIS';
                return (
                  <article key={`${display(candidate.technique_id)}-${index}`} className="mt-3 border border-zinc-800 bg-[#090a0d] p-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <strong className="text-sm text-white">{display(candidate.technique_id)} · {display(candidate.technique)}</strong>
                      <span className={`px-2 py-1 text-[9px] font-bold border ${isHypothesis ? 'border-purple-700/60 bg-purple-950/30 text-purple-200' : 'border-amber-700/60 bg-amber-950/30 text-amber-200'}`}>
                        {display(candidate.status)} · {display(candidate.confidence)}
                      </span>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-zinc-300">{display(candidate.rationale)}</p>
                    <div className="mt-3 space-y-1.5 border-t border-zinc-900 pt-2 text-[11px] font-mono">
                      {Boolean(candidate.required_evidence) && (
                        <div className="text-zinc-400">
                          <span className="text-zinc-500 font-bold uppercase text-[9px]">Required evidence:</span> {display(candidate.required_evidence)}
                        </div>
                      )}
                      {Boolean(candidate.observed_supporting_evidence) && (
                        <div className="text-emerald-400">
                          <span className="text-zinc-500 font-bold uppercase text-[9px]">Observed support:</span> {display(candidate.observed_supporting_evidence)}
                        </div>
                      )}
                      {Boolean(candidate.missing_or_contradictory_evidence) && (
                        <div className="text-amber-300">
                          <span className="text-zinc-500 font-bold uppercase text-[9px]">Limitations / Gaps:</span> {display(candidate.missing_or_contradictory_evidence)}
                        </div>
                      )}
                    </div>
                    <div className="mt-2 break-all text-[9px] text-zinc-500">Evidence record(s): {display(candidate.evidence_record_hashes)}</div>
                    {typeof candidate.reference_url === 'string' && candidate.reference_url.startsWith('https://attack.mitre.org/techniques/') && <a href={candidate.reference_url} target="_blank" rel="noreferrer" className="mt-2 inline-block text-[10px] text-cyan-300 underline underline-offset-2">MITRE ATT&amp;CK technique reference</a>}
                  </article>
                );
              })}
              {mappingsWithheld.map((item, index) => <p key={index} className="mt-3 border-l-2 border-zinc-600 pl-3 text-[11px] text-zinc-400">{display(item.technique_id)} withheld: {display(item.reason)}</p>)}
            </>}
          </section>}

          {tab === 'technical_evidence' && <section className="space-y-3">
            <h3 className="text-xs font-bold uppercase tracking-wider text-white">Received event evidence</h3>
            {observations.length === 0 ? <p className="border border-zinc-800 p-4 text-xs text-zinc-500">No source event records were transmitted. The Runtime decision is displayed as an agent claim without raw event support.</p> : observations.map((item, i) => {
              const event = item.event;
              const type = String(event.event_type || event.eventType || 'EVENT').toUpperCase();
              const payload = asRecord(event.payload || event.data);
              const identity = asRecord(event.process_identity || event.processIdentity);
              const execution = item.execution_context;
              return <article key={i} className="border border-zinc-800 bg-[#0e1015] p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2"><div className="text-xs font-bold text-emerald-300">{type} · record #{display(item.sequence)}</div><div className="text-[10px] text-zinc-500">{formatTime(eventTime(event))}</div></div>
                <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                  <Card label="Executable" value={display(identity.executable_path || identity.binary_path || payload.binary)} detail={`PID ${display(identity.pid)} · exec ${display(identity.exec_id)}`} />
                  {type === 'PROCESS_EXEC' && <Card label="Captured command" value={display(execution.command_display)} detail={`Capture: ${display(execution.arguments_capture_status)} · recognized secrets redacted before Cloud`} />}
                  {type.startsWith('FILE_') && <Card label="File path" value={display(payload.path || payload.file_path || payload.filename)} detail={`Return code ${display(payload.return_code)}`} />}
                  {type.startsWith('NETWORK_') && <Card label="Peer / result" value={`${display(payload.destination_ip || payload.destination_host || payload.host)}${payload.destination_port || payload.port ? `:${display(payload.destination_port || payload.port)}` : ''}`} detail={`Return code ${display(payload.return_code)}`} />}
                  <Card label="Source event key" value={display(event.source_event_key || event.sourceEventKey)} />
                  <Card label="Ledger record hash" value={display(item.proof.record_hash)} detail={display(item.proof.verification_status)} />
                </div>
              </article>;
            })}
          </section>}

          {tab === 'provenance' && <section className="space-y-4">
            <div className="border border-amber-900/60 bg-amber-950/20 p-4 text-xs leading-relaxed text-amber-100">Cloud authenticated the host token and stored this payload. The local SQLite chain is agent-reported and has not been independently verified or externally time-anchored.</div>
            <Card label="Runtime evidence digest" value={incident.evidence_record_hash || 'Not supplied'} detail="SHA-256 format checked at ingest; digest correspondence is not independently proven" />
            <div className="grid gap-3 sm:grid-cols-2">
              <Card label="Evidence verification" value={display(evidence.verification_status || 'NOT_VERIFIED')} detail="Agent-reported ledger hashes · Cloud independent audit pending" />
              <Card label="External timestamp anchor" value={evidence.external_anchor === false ? 'NOT ANCHORED (external_anchor: false)' : display(evidence.external_anchor ?? 'Not anchored')} detail="RFC 3161 TSA token not included" />
            </div>
            <section className="border border-zinc-800 bg-[#0e1015] p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-white">Ledger record links</h3>
              {observations.length === 0 ? <p className="mt-3 text-xs text-zinc-500">No ledger record links were supplied.</p> : <div className="mt-3 space-y-2">{observations.map((item, i) => <div key={i} className="break-all border border-zinc-800 bg-black/20 p-3 font-mono text-[10px] text-zinc-300"><div>Sequence: {display(item.sequence)}</div><div>Previous hash: {display(item.proof.previous_hash)}</div><div>Record hash: {display(item.proof.record_hash)}</div><div>Verification: {display(item.proof.verification_status)}</div></div>)}</div>}
            </section>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Card label="Received at" value={display(ingest.received_at)} />
              <Card label="Transport authentication" value={display(ingest.transport_authentication)} />
              <Card label="Agent integrity" value={display(ingest.agent_integrity)} />
                  <Card label="Cloud analysis status" value={display(ingest.analysis_status || envelope.analysis_status)} detail={display(ingest.analysis_trigger)} />
              <Card label="Payload digest" value={display(ingest.payload_sha256)} />
              <Card label="Redacted fields" value={display(ingest.redacted_field_count)} />
            </div>
          </section>}

          {tab === 'response' && <section className="space-y-5">
            <div className="border border-cyan-900/60 bg-cyan-950/20 p-4 text-xs leading-relaxed text-cyan-100 flex flex-wrap items-center justify-between gap-3">
              <div>
                <strong className="text-sm font-bold text-white block">Runtime Response Status</strong>
                <span>Runtime is configured to observe without containment. Cloud has not dispatched host commands; the remote investigation executor is unavailable in this deployment.</span>
              </div>
              <span className="border border-cyan-500/40 bg-cyan-500/10 px-3 py-1 text-[10px] font-bold text-cyan-300">
                STATUS: {display(cloudAssessmentBlock.mitigation_status || 'NO_HOST_ACTION_EXECUTED')}
              </span>
            </div>

            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Card label="Host Policy Posture" value={display(runtimeDecisionBlock.posture || incident.containment_level)} detail={display(runtimeDecisionBlock.enforcement_suppressed_reason || 'Active policy')} />
              <Card label="Cloud Action Status" value={display(cloudAssessmentBlock.mitigation_status || 'NO_HOST_ACTION_EXECUTED')} detail="No host commands executed" />
              <Card label="Host Commands Dispatched" value={String(actionExecutionRecord.commands_executed ?? 0)} detail="No durable queue or Runtime task executor is configured." />
              <Card label="Action Lifecycle State" value={recommendedPlan.length > 0 ? display(recommendedPlan[0].state || 'RECOMMENDED') : 'NO_PLAN'} detail="Recommendation state; no host action is evidenced." />
            </div>

            <section className="border border-zinc-800 bg-[#0e1015] p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2">
                <h3 className="text-xs font-bold uppercase tracking-wider text-emerald-300">Recommended Response &amp; Mitigation Plan</h3>
                <span className="text-[10px] text-zinc-500">Requires Level 0–3 Governance Authorization</span>
              </div>
              {recommendedPlan.length === 0 ? (
                <p className="mt-3 text-xs text-zinc-500">No active response plan proposed for this incident.</p>
              ) : (
                <div className="mt-3 space-y-3">
                  {recommendedPlan.map((planItem, idx) => {
                    const target = asRecord(planItem.target);
                    const governance = asRecord(planItem.governance);
                    return (
                      <article key={idx} className="border border-zinc-800 bg-[#090a0d] p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="border border-emerald-600 bg-emerald-950/40 px-2 py-0.5 text-[10px] font-mono font-bold text-emerald-300">
                              {display(planItem.action_id)}
                            </span>
                            <strong className="text-sm text-zinc-100">{display(planItem.title)}</strong>
                          </div>
                          <div className="flex items-center gap-2">
                            <span className="border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[9px] font-bold text-amber-300">
                              PRIORITY {display(planItem.priority)}
                            </span>
                            <span className="border border-cyan-500/40 bg-cyan-500/10 px-2 py-0.5 text-[9px] font-bold text-cyan-300">
                              {display(planItem.state)}
                            </span>
                          </div>
                        </div>

                        <p className="mt-2 text-xs leading-relaxed text-zinc-300">{display(planItem.rationale)}</p>

                        <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4 border-t border-zinc-800/80 pt-3 text-[11px]">
                          <div><span className="text-zinc-500">Category:</span> <span className="text-zinc-200">{display(planItem.category)}</span></div>
                          <div><span className="text-zinc-500">Target:</span> <span className="text-zinc-200">{display(target.type)} ({display(target.identifier)})</span></div>
                          <div><span className="text-zinc-500">Required Level:</span> <span className="text-cyan-300 font-mono">{display(governance.authorization_level_required)}</span></div>
                          <div><span className="text-zinc-500">Reversible:</span> <span className="text-zinc-200">{governance.reversible === true ? 'Yes' : 'No'}</span></div>
                        </div>

                        {Boolean(governance.rollback_procedure) && (
                          <div className="mt-2 border-l-2 border-amber-500 pl-3 text-[10px] text-amber-200/90 font-mono">
                            Rollback: {display(governance.rollback_procedure)}
                          </div>
                        )}
                      </article>
                    );
                  })}
                </div>
              )}
            </section>

            <section className="border border-zinc-800 bg-[#0e1015] p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-white">Runtime Host Containment Telemetry</h3>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <Card label="Requested Action" value={display(containment.requested_action || decision.requested_action)} detail="A request or recommendation is not proof of execution" />
                <Card label="Action Receipt" value={incident.containment_status === 'OBSERVED' ? 'OBSERVED · OBSERVE_ONLY (No host action)' : incident.containment_status} detail={incident.containment_level === 'R1' ? 'Policy R1 · Observe-only active' : `Level reported: ${incident.containment_level}`} />
                <Card label="Actual Action" value={display(containment.actual_action || 'NONE')} detail="Only populated when Runtime provided an outcome" />
                <Card label="Result Ledger Hash" value={display(containment.result_record_hash || 'None (no host action executed)')} detail="No hash means no result record was supplied" />
              </div>
              {Boolean(containment.details) && (
                <div className="mt-3 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                  <Card label="Runtime action outcome" value={display(asRecord(containment.details).status || asRecord(asRecord(containment.details).outcome).status)} />
                  <Card label="Action detail" value={display(asRecord(asRecord(containment.details).outcome).actionTaken || asRecord(asRecord(containment.details).outcome).action_taken)} />
                  <Card label="Completed at" value={display(asRecord(asRecord(containment.details).outcome).completedAt || asRecord(asRecord(containment.details).outcome).completed_at)} />
                </div>
              )}
              {!containment.actual_action && (
                <p className="mt-3 border border-zinc-800 bg-[#090a0d] p-3 text-xs text-zinc-400">
                  No completed containment action is evidenced in this receipt. No host command was initiated by this Cloud case view.
                </p>
              )}
            </section>
          </section>}

          {tab === 'tasks' && <section className="space-y-4">
            <div className="border border-cyan-900/60 bg-cyan-950/20 p-4 text-xs leading-relaxed text-cyan-100 flex flex-wrap items-center justify-between gap-3">
              <div>
                <strong className="font-bold text-white block">Investigation recommendations · governed L0 host tasks</strong>
                <span>Cloud interprets received evidence. When the enrolled host advertises its opt-in executor, an operator can request fixed read-only procedures; Runtime observations remain agent-reported.</span>
              </div>
              <button
                onClick={() => void fetchTasks()}
                disabled={tasksLoading}
                className="rounded border border-zinc-700 px-3 py-1.5 text-[10px] text-zinc-300 hover:bg-zinc-800 disabled:opacity-50"
              >
                {tasksLoading ? 'Refreshing…' : 'Refresh Task Ledger'}
              </button>
            </div>

            {/* Investigation Assistant */}
            {(() => {
              const fp = forensicParams;
              const plan = buildInvestigationPlan(fp, incident, analysis);
              const isSynthetic = fp.is_synthetic;

              const executePackage = async (pkg: PlanPackage) => {
                if (!taskExecutionAvailable) {
                  setTaskMessage('Investigation recommendations only: no task was created or sent to the host because this deployment has no durable queue or Runtime task executor.');
                  return;
                }
                if (pkg.adapter_type !== 'HOST_DISPATCH') {
                  setTaskMessage('Este paquete se analiza dentro de Sentinel Cloud; no requiere ni ejecuta una tarea en el host.');
                  return;
                }
                if (isSynthetic && pkg.adapter_type === 'HOST_DISPATCH') return;
                setEnqueuingTask(true);
                setTaskMessage(null);
                let queued = 0;
                const errors: string[] = [];
                for (const playbookId of pkg.playbook_ids) {
                  try {
                    const ok = await handleEnqueueTask(playbookId, pkg.scope);
                    if (ok) queued++;
                    else errors.push(playbookId);
                  } catch (err: unknown) {
                    errors.push(`${playbookId}: ${err instanceof Error ? err.message : String(err)}`);
                  }
                }
                setTaskMessage(errors.length ? `Queued ${queued}/${pkg.playbook_ids.length}; failed: ${errors.join(', ')}` : `Queued ${queued} L0 read-only task(s) for ${pkg.title}.`);
                setEnqueuingTask(false);
                void fetchTasks();
              };

              const executeFullPlan = async () => {
                if (!taskExecutionAvailable) {
                  setTaskMessage('Investigation recommendations only: no tasks were created or dispatched.');
                  return;
                }
                const active = plan.filter(pkg => !isSynthetic || pkg.is_synthetic_safe);
                for (const pkg of active) {
                  await executePackage(pkg);
                }
              };

              const p0 = plan.filter(p => p.priority === 'P0');
              const p1 = plan.filter(p => p.priority === 'P1');
              const p2 = plan.filter(p => p.priority === 'P2');

              return (
                <div className="space-y-4">
                  {/* Action Banner */}
                  <div className="flex flex-wrap items-center justify-between gap-3 border border-zinc-700 bg-[#0e1015] px-4 py-3">
                    <div>
                      <div className="text-[9px] uppercase tracking-widest text-zinc-500">Recommended Investigation Plan</div>
                      <div className="mt-0.5 text-xs font-bold text-white">Evidence-derived · Deterministic · Recommendations only</div>
                    </div>
                    <button
                      onClick={() => void executeFullPlan()}
                      disabled={!taskExecutionAvailable || enqueuingTask || (isSynthetic && plan.every(p => !p.is_synthetic_safe))}
                      title={taskExecutionAvailable ? 'Dispatch the recommended investigation plan' : 'No durable queue or Runtime task executor is configured'}
                      className="rounded border border-zinc-700 bg-zinc-800/40 px-4 py-2 text-[10px] font-bold text-zinc-500 disabled:opacity-60"
                    >
                      {enqueuingTask ? 'Dispatching…' : 'Execution unavailable'}
                    </button>
                  </div>

                  {/* Synthetic Mode Alert */}
                  {isSynthetic && (
                    <div className="border border-amber-500/50 bg-amber-500/10 p-3">
                      <div className="text-[10px] font-bold uppercase tracking-widest text-amber-300">⚠ Laboratory Mode — Synthetic Fixture Detected</div>
                      <div className="mt-1 text-xs text-amber-200/80">
                        {fp.synthetic_reason ? `${fp.synthetic_reason}. ` : ''}
                        Host dispatch is blocked for synthetic incidents. This plan is advisory; no investigation procedure has been executed.
                      </div>
                    </div>
                  )}

                  {/* Extracted Evidence Parameters */}
                  <div className="border border-zinc-800 bg-[#0e1015] p-4">
                    <div className="mb-3 text-[9px] uppercase tracking-widest text-zinc-500">Extracted Evidence Parameters &amp; Provenance</div>
                    <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                      {[
                        { label: 'HOST_ID', values: fp.host_id ? [fp.host_id] : [], provenance: fp.host_id ? 'EXTRACTED' : 'UNKNOWN', sources: fp.field_paths.HOST_ID || [] },
                        { label: 'BOOT_ID', values: fp.boot_id ? [fp.boot_id] : [], provenance: fp.boot_id ? 'EXTRACTED' : 'UNKNOWN', sources: fp.field_paths.BOOT_ID || [] },
                        { label: 'EXEC_IDs', values: fp.exec_ids, provenance: fp.exec_ids.length > 1 ? 'MULTI-EVENT' : fp.exec_ids.length === 1 ? 'EXTRACTED' : 'UNKNOWN', sources: fp.field_paths.EXEC_IDs || [] },
                        { label: 'HOST_PIDs', values: fp.pids.map(String), provenance: fp.pid_conflicts.length > 0 ? 'CONFLICTING' : fp.pids.length > 1 ? 'MULTI-EVENT' : fp.pids.length === 1 ? 'EXTRACTED' : 'UNKNOWN', sources: fp.field_paths.HOST_PIDs || [] },
                        { label: 'BINARIES', values: fp.binaries, provenance: fp.binaries.length > 1 ? 'MULTI-EVENT' : fp.binaries.length === 1 ? 'EXTRACTED' : 'UNKNOWN', sources: fp.field_paths.BINARIES || [] },
                        { label: 'FILE_PATHS', values: fp.file_paths, provenance: fp.file_paths.length > 1 ? 'MULTI-EVENT' : fp.file_paths.length === 1 ? 'EXTRACTED' : 'UNKNOWN', sources: fp.field_paths.FILE_PATHS || [] },
                        { label: 'DEST_IPs', values: fp.dest_ips, provenance: fp.dest_ips.length > 0 ? 'EXTRACTED' : 'UNKNOWN', sources: fp.field_paths.DEST_IPs || [] },
                        { label: 'DEST_PORTS', values: fp.dest_ports.map(String), provenance: fp.dest_ports.length > 0 ? 'EXTRACTED' : 'UNKNOWN', sources: fp.field_paths.DEST_PORTS || [] },
                      ].map(item => {
                        const color = item.provenance === 'CONFLICTING' ? 'border-rose-500/40 bg-rose-500/10 text-rose-300' : item.provenance === 'MULTI-EVENT' ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300' : item.provenance === 'EXTRACTED' ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-zinc-700 bg-zinc-900 text-zinc-500';
                        return (
                          <div key={item.label} className="border border-zinc-800 bg-[#090a0d] p-2">
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-[9px] font-bold uppercase tracking-widest text-zinc-500">{item.label}</span>
                              <span className={`border px-1.5 py-0.5 text-[8px] font-bold ${color}`}>{item.provenance}</span>
                            </div>
                            <div className="mt-1 break-all font-mono text-[10px] text-zinc-200">
                              {item.values.length === 0 ? <span className="text-zinc-600">—</span> : item.values.slice(0, 3).map((v: string, i: number) => <div key={i}>{v}</div>)}
                              {item.values.length > 3 && <div className="text-zinc-500">+{item.values.length - 3} more</div>}
                            </div>
                            {item.sources.length > 0 && <div className="mt-2 break-all border-t border-zinc-800 pt-1.5 font-mono text-[8px] text-zinc-600">Source: {item.sources.join(' · ')}</div>}
                          </div>
                        );
                      })}
                    </div>

                    {/* PID Conflict Alert */}
                    {fp.pid_conflicts.length > 0 && (
                      <div className="mt-3 border border-rose-500/40 bg-rose-500/5 p-3">
                        <div className="text-[10px] font-bold uppercase tracking-widest text-rose-300">⚠ Identity Conflict Detected — {fp.pid_conflicts.length} exec_id(s) mapped to multiple PIDs</div>
                        {fp.pid_conflicts.map((c: ClientForensicParams['pid_conflicts'][number], i: number) => (
                          <div key={i} className="mt-1 font-mono text-[10px] text-rose-200/80">
                            exec_id <span className="text-rose-300">{c.exec_id.slice(0, 24)}…</span> → PIDs [{c.pids.join(', ')}] — An active process instance cannot change PID.
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Investigation Packages */}
                  <div className="border border-zinc-800 bg-[#0e1015] p-4">
                    <div className="mb-3 flex items-center justify-between">
                      <div className="text-[9px] uppercase tracking-widest text-zinc-500">Recommended Investigation Packages · {plan.length} available</div>
                    </div>
                    <div className={`mb-3 border p-3 text-[10px] ${taskExecutionAvailable ? 'border-emerald-900 bg-emerald-950/20 text-emerald-200' : 'border-amber-900 bg-amber-950/20 text-amber-200'}`}>
                      Runtime host tasks: {taskExecutionAvailable ? 'L0 read-only executor online' : 'not ready'}{taskExecutionReason ? ` · ${taskExecutionReason}` : ''}. Cloud recommendations and host observations are displayed separately.
                    </div>
                    <div className="space-y-3">
                      {[...p0, ...p1, ...p2].map(pkg => {
                        const suppressed = isSynthetic && !pkg.is_synthetic_safe;
                        const priorityColor = pkg.priority === 'P0' ? 'border-rose-500/50 bg-rose-500/10 text-rose-300' : pkg.priority === 'P1' ? 'border-amber-500/50 bg-amber-500/10 text-amber-300' : 'border-zinc-600 bg-zinc-800 text-zinc-400';
                        const adapterColor = pkg.adapter_type === 'CLOUD_LOCAL' ? 'border-emerald-500/40 bg-emerald-500/5 text-emerald-400' : 'border-cyan-500/40 bg-cyan-500/5 text-cyan-400';
                        return (
                          <article key={pkg.package_id} className={`border p-4 ${suppressed ? 'border-zinc-800 bg-[#090a0d] opacity-50' : 'border-zinc-700 bg-[#090a0d]'}`}>
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className={`border px-2 py-0.5 text-[9px] font-bold ${priorityColor}`}>{pkg.priority}</span>
                                <span className="text-xs font-bold text-white">{pkg.title}</span>
                                <span className={`border px-1.5 py-0.5 text-[8px] font-bold ${adapterColor}`}>{pkg.adapter_type}</span>
                                {suppressed && <span className="border border-zinc-600 px-2 py-0.5 text-[8px] font-bold text-zinc-500">SUPPRESSED</span>}
                              </div>
                              {!suppressed && (
                                <button
                                  onClick={() => void executePackage(pkg)}
                                  disabled={!taskExecutionAvailable || enqueuingTask || pkg.adapter_type !== 'HOST_DISPATCH'}
                                  title={pkg.adapter_type !== 'HOST_DISPATCH' ? 'Cloud-local analysis; no host task is required' : taskExecutionAvailable ? 'Queue this L0 read-only investigation package' : 'Runtime host is offline or has not enabled the task executor'}
                                  className="rounded border border-zinc-700 px-3 py-1 text-[10px] font-bold text-zinc-500 disabled:opacity-60"
                                >
                                  {pkg.adapter_type !== 'HOST_DISPATCH' ? 'Cloud-local analysis' : taskExecutionAvailable ? 'Queue read-only tasks' : 'Runtime not ready'}
                                </button>
                              )}
                            </div>
                            {suppressed && <div className="mt-1 text-[10px] text-zinc-600">Suppressed: synthetic incident — host dispatch blocked. No Cloud-local procedure has run from this task panel.</div>}
                            {!suppressed && (
                              <>
                                <div className="mt-2 flex flex-wrap gap-1.5 text-[8px] font-bold uppercase tracking-wide">
                                  <span className="border border-zinc-700 px-2 py-1 text-zinc-400">Authorization: {pkg.adapter_type === 'HOST_DISPATCH' && taskExecutionAvailable ? 'operator-dispatched · L0 read-only' : 'analysis recommendation'}</span>
                                  <span className="border border-zinc-700 px-2 py-1 text-zinc-400">Execution: {pkg.adapter_type === 'HOST_DISPATCH' ? 'not started' : 'Cloud-local; see Evidence analysis'}</span>
                                  {pkg.adapter_type === 'HOST_DISPATCH' ? (
                                    <span className="border border-amber-700/60 px-2 py-1 text-amber-300">Dispatch: {taskExecutionAvailable ? 'host connected · ready for operator request' : 'host executor offline or disabled'}</span>
                                  ) : (
                                    <span className="border border-cyan-800 px-2 py-1 text-cyan-300">Location: Cloud-local recommendation; procedure not run here</span>
                                  )}
                                </div>
                                <div className="mt-2 text-[11px] text-zinc-300">{pkg.goal}</div>
                                <ul className="mt-2 list-disc space-y-0.5 pl-4 text-[10px] text-zinc-500">
                                  {pkg.justification.map((j, i) => <li key={i}>{j}</li>)}
                                </ul>
                                <div className="mt-2 flex flex-wrap gap-1.5">
                                  {pkg.playbook_ids.map(id => (
                                    <span key={id} className="border border-cyan-500/30 bg-cyan-950/30 px-2 py-0.5 font-mono text-[9px] text-cyan-400">{id}</span>
                                  ))}
                                </div>
                                <div className="mt-2 rounded border border-zinc-800 bg-black/40 p-2">
                                  <span className="text-[9px] uppercase font-bold text-zinc-600">Auto-filled scope: </span>
                                  <code className="font-mono text-[10px] text-zinc-300">{JSON.stringify(pkg.scope)}</code>
                                </div>
                              </>
                            )}
                          </article>
                        );
                      })}
                    </div>
                  </div>

                  {taskMessage && (
                    <p className={`text-xs ${taskMessage.startsWith('Error') ? 'text-rose-400' : 'text-emerald-300'}`}>{taskMessage}</p>
                  )}

                  <details className="border border-zinc-800 bg-[#0e1015]">
                    <summary className="cursor-pointer p-3 text-[10px] font-bold uppercase tracking-wider text-zinc-500 hover:text-zinc-300">Manual L0 read-only host inspection</summary>
                    <div className="border-t border-zinc-800 p-4 space-y-3">
                      <p className="text-xs text-zinc-400">Only registered read-only procedures are dispatched. Cloud and Runtime require the PID, path, or network target to exist in this incident’s evidence and bind PID inspection to the host boot ID. No arbitrary command or containment action is accepted.</p>
                      <div className="grid gap-3 md:grid-cols-3">
                        <label className="text-[10px] text-zinc-500">Playbook<select value={selectedPlaybook} onChange={event => setSelectedPlaybook(event.target.value)} className="mt-1 w-full border border-zinc-700 bg-black p-2 font-mono text-[10px] text-zinc-200">
                          {['LINUX.PROCESS.IDENTITY','LINUX.PROCESS.TREE','LINUX.PROCESS.HISTORY','LINUX.NETWORK.SOCKETS','LINUX.NETWORK.CONNECTIONS','LINUX.NETWORK.CONNECTION_HISTORY','LINUX.CONTAINER.NAMESPACES','LINUX.CONTAINER.MOUNTS','LINUX.FILE.METADATA','LINUX.FILE.ACCESS_HISTORY','LINUX.SENSOR.HEALTH','LINUX.EVIDENCE.VERIFY'].map(id => <option key={id} value={id}>{id}</option>)}
                        </select></label>
                        <label className="text-[10px] text-zinc-500">PID (when applicable)<input value={scopePid} onChange={event => setScopePid(event.target.value)} inputMode="numeric" className="mt-1 w-full border border-zinc-700 bg-black p-2 font-mono text-[10px] text-zinc-200" placeholder={forensicParams.pids[0] ? String(forensicParams.pids[0]) : 'evidence-derived PID'} /></label>
                        <label className="text-[10px] text-zinc-500">Path (file metadata/history)<input value={scopePath} onChange={event => setScopePath(event.target.value)} className="mt-1 w-full border border-zinc-700 bg-black p-2 font-mono text-[10px] text-zinc-200" placeholder={forensicParams.file_paths[0] || '/absolute/path/from/evidence'} /></label>
                      </div>
                      <button onClick={() => void handleEnqueueTask()} disabled={!taskExecutionAvailable || enqueuingTask} className="rounded border border-cyan-700 bg-cyan-950/40 px-3 py-2 text-[10px] font-bold text-cyan-200 disabled:opacity-50">{enqueuingTask ? 'Queueing…' : taskExecutionAvailable ? 'Queue read-only inspection' : 'Runtime host not ready'}</button>
                    </div>
                  </details>
                </div>
              );
            })()}

            <section className="border border-zinc-800 bg-[#0e1015] p-4">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold uppercase tracking-wider text-white">Investigation Task Ledger</h3>
                <span className="text-[10px] text-zinc-500">{tasks.length} task(s) on record</span>
              </div>

              {tasks.length === 0 ? (
                <p className="mt-3 border border-zinc-800 bg-[#090a0d] p-3 text-xs text-zinc-500">
                  No remote investigation tasks have been queued for this incident yet.
                </p>
              ) : (
                <div className="mt-3 space-y-3">
                  {tasks.map((task) => (
                    <article key={task.task_id} className="border border-zinc-800 bg-[#090a0d] p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="border border-cyan-500/40 bg-cyan-950/40 px-2 py-0.5 text-[10px] font-mono font-bold text-cyan-300">
                            {task.playbook_id}
                          </span>
                          <span className="text-xs font-mono text-zinc-400">{task.task_id}</span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className={`px-2 py-0.5 text-[9px] font-bold ${
                            task.status === 'COMPLETED' ? 'border border-emerald-500/40 bg-emerald-500/10 text-emerald-300' :
                            task.status === 'FAILED' ? 'border border-rose-500/40 bg-rose-500/10 text-rose-300' :
                            'border border-amber-500/40 bg-amber-500/10 text-amber-300'
                          }`}>
                            {task.status}
                          </span>
                          <span className="border border-zinc-700 bg-zinc-800 px-2 py-0.5 text-[9px] font-mono text-zinc-400">
                            NONCE {task.nonce?.slice(0, 8)}…
                          </span>
                        </div>
                      </div>

                      <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 text-[11px] text-zinc-400">
                        <div>Host: <span className="font-mono text-zinc-200">{task.host_id}</span></div>
                        <div>Duration: <span className="font-mono text-zinc-200">{typeof task.execution_duration_ms === 'number' ? `${task.execution_duration_ms} ms` : '—'}</span></div>
                        <div>Queued: <span className="text-zinc-200">{formatTime(task.created_at)}</span></div>
                        <div>Runtime completed: <span className="text-zinc-200">{task.completed_at ? formatTime(task.completed_at) : 'Pending'}</span></div>
                        <div>Cloud received: <span className="text-zinc-200">{task.result_received_at ? formatTime(task.result_received_at) : 'Pending'}</span></div>
                      </div>

                      {task.analysis_summary && (
                        <div className="mt-3 space-y-2 border border-cyan-900/50 bg-cyan-950/10 p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-[10px] font-bold uppercase tracking-wide text-cyan-300">Sentinel Cloud task interpretation · {String(task.analysis_summary.analyzer_version || 'unknown')}</span>
                            <span className="text-[9px] font-mono text-amber-300">AGENT_REPORTED_NOT_CLOUD_VERIFIED</span>
                          </div>
                          <p className="text-xs leading-relaxed text-zinc-200">{String(task.analysis_summary.conclusion || '')}</p>
                          {Array.isArray(task.analysis_summary.findings) && task.analysis_summary.findings.length > 0 && (
                            <ul className="space-y-2">{task.analysis_summary.findings.map((item, index) => {
                              const finding = asRecord(item);
                              return <li key={`${String(finding.code || 'finding')}-${index}`} className="border-l-2 border-cyan-700 pl-2">
                                <div className="text-[10px] font-bold text-zinc-200">{String(finding.title || finding.code || 'Finding')} <span className="ml-1 text-[8px] font-normal text-cyan-400">{String(finding.confidence || 'LIMITED')}</span></div>
                                <div className="mt-0.5 text-[10px] leading-relaxed text-zinc-400">{String(finding.detail || '')}</div>
                              </li>;
                            })}</ul>
                          )}
                          {Array.isArray(task.analysis_summary.next_steps) && task.analysis_summary.next_steps.length > 0 && <div><div className="text-[9px] font-bold uppercase tracking-wide text-zinc-400">Recommended follow-up</div><ul className="mt-1 list-disc space-y-0.5 pl-4 text-[10px] text-zinc-400">{task.analysis_summary.next_steps.map((item, index) => <li key={index}>{String(item)}</li>)}</ul></div>}
                          {Array.isArray(task.analysis_summary.limitations) && <div className="text-[9px] text-zinc-500">{task.analysis_summary.limitations.map(String).join(' · ')}</div>}
                          {task.result_hash && <div className="break-all font-mono text-[9px] text-zinc-500">Output SHA-256: {task.result_hash}</div>}
                          {Boolean(task.output_data) && <details className="border-t border-zinc-800 pt-2"><summary className="cursor-pointer text-[9px] uppercase text-zinc-500">Raw task output and provenance</summary><pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all bg-black/60 p-2 text-[9px] font-mono text-emerald-300">{JSON.stringify(task.output_data, null, 2)}</pre></details>}
                        </div>
                      )}
                      {task.error_reason && (
                        <div className="mt-2 text-xs text-rose-400">
                          Error: {task.error_reason}
                        </div>
                      )}
                    </article>
                  ))}
                </div>
              )}
            </section>
          </section>}

          {tab === 'raw' && <section>
            <div className="mb-3 flex items-center justify-between gap-2"><h3 className="text-xs font-bold uppercase tracking-wider text-white">Sanitized incident report</h3><button onClick={() => onCopy(rawReport)} className="rounded border border-zinc-700 px-3 py-2 text-[10px] text-zinc-200 hover:bg-zinc-800">{copied ? 'Copied' : 'Copy JSON'}</button></div>
            <pre className="max-h-[65vh] overflow-auto whitespace-pre-wrap break-all border border-zinc-800 bg-[#090a0d] p-4 text-[10px] text-zinc-300">{rawReport}</pre>
          </section>}

          {tab === 'diagnostics' && <section className="space-y-4">
            <div className="border border-zinc-800 bg-[#0e1015] p-4 text-xs text-zinc-400">Only measurements explicitly transmitted by Runtime are shown. Receipt time is not a sensor or detection latency measurement.</div>
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Card label="Runtime observation state" value={display(evidenceQuality.runtime_observability_state || decision.observability_state || 'UNKNOWN')} detail="Unknown/degraded coverage limits negative conclusions" />
              <Card label="Records attached / analyzed by Cloud" value={`${display(observedEvents)} / ${analysis ? display(analysis.observation_count_analyzed) : 'Not run'}`} detail={analysis ? `Runtime reported ${display(analysis.observation_count_reported)} record(s)` : 'Attachment count is not an analysis count'} />
              <Card label="Event families" value={display(evidenceQuality.event_types || [...new Set(observations.map(item => item.event.event_type))])} />
              <Card label="Analyzer version" value={display(analysis?.analyzer_version || 'NOT_RUN')} detail={display(analysis?.generated_at)} />
            </div>
            {Array.isArray(evidenceQuality.limitations) && evidenceQuality.limitations.length > 0 && <div><h4 className="text-[10px] font-bold uppercase text-amber-300">Missing evidence</h4><ul className="mt-2 list-disc space-y-1 pl-5 text-[11px] text-zinc-400">{evidenceQuality.limitations.map((item, i) => <li key={i}>{display(item)}</li>)}</ul></div>}
            {Object.keys(benchmark).length > 0 ? <div className="border border-zinc-800 bg-[#090a0d] p-4 text-xs text-zinc-400">Runtime supplied performance fields. See the Raw report tab for the exact measurement payload.</div> : <p className="border border-zinc-800 bg-[#090a0d] p-4 text-xs text-zinc-500">No per-event performance measurements were included.</p>}
            <Card label="Cloud receipt time" value={formatTime(incident.created_at)} detail="Database insert timestamp" />
          </section>}
        </main>
      </section>
    </div>
  );
}
