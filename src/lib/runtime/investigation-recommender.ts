import { randomUUID } from 'node:crypto';
import type { ExtractedForensicParameters } from './evidence-extractor';

export type InvestigationPackageId =
  | 'PROCESS_IDENTITY_INVESTIGATION'
  | 'SUSPICIOUS_NETWORK_INVESTIGATION'
  | 'SENSITIVE_FILE_ACCESS_INVESTIGATION'
  | 'CONTAINER_BOUNDARY_INVESTIGATION'
  | 'CREDENTIAL_ACCESS_INVESTIGATION'
  | 'EVIDENCE_INTEGRITY_INVESTIGATION'
  | 'SENSOR_HEALTH_INVESTIGATION'
  | 'CLOUD_FIXTURE_VALIDATION';

export interface InvestigationRecommendation {
  recommendation_id: string;
  package_id: InvestigationPackageId;
  package_title: string;
  playbook_ids: string[];          // ordered list of playbooks in this package
  investigation_goal: string;
  evidence_justification: string[];
  extracted_params: Record<string, unknown>;  // params auto-filled from evidence
  missing_params: string[];
  conflicting_params: string[];
  authorization_level: 'L0_PASSIVE_READ';
  risks: string[];
  limitations: string[];
  applicable_policy: string;
  is_synthetic_safe: boolean;      // true = can run on synthetic/lab without host dispatch
  adapter_type: 'HOST_DISPATCH' | 'CLOUD_LOCAL';
  priority: 'P0' | 'P1' | 'P2';
}

export interface InvestigationPlan {
  plan_id: string;
  incident_id: string;
  generated_at: string;
  is_synthetic: boolean;
  synthetic_mode_active: boolean;  // true = only CLOUD_LOCAL procedures shown
  recommendations: InvestigationRecommendation[];
  suppressed_packages: { package_id: InvestigationPackageId; reason: string }[];
  extraction_summary: {
    total_events: number;
    pid_conflicts: number;
    identity_conflicts: number;
    missing_fields: string[];
  };
}

// ---- Package metadata ----
interface PackageMeta {
  title: string;
  playbook_ids: string[];
  investigation_goal: string;
  adapter_type: 'HOST_DISPATCH' | 'CLOUD_LOCAL';
  is_synthetic_safe: boolean;
  risks: string[];
  limitations: string[];
  applicable_policy: string;
}

const PACKAGE_META: Record<InvestigationPackageId, PackageMeta> = {
  PROCESS_IDENTITY_INVESTIGATION: {
    title: 'Process Identity Conflict Investigation',
    playbook_ids: ['LINUX.PROCESS.IDENTITY', 'LINUX.PROCESS.TREE', 'LINUX.PROCESS.HISTORY'],
    investigation_goal: 'Resolve exec_id-to-PID mapping conflicts and confirm authoritative process identity.',
    adapter_type: 'HOST_DISPATCH',
    is_synthetic_safe: false,
    risks: ['Process may have exited before dispatch'],
    limitations: ['Requires live host connectivity'],
    applicable_policy: 'SEC-POL-PROCESS-IDENTITY-L0',
  },
  SUSPICIOUS_NETWORK_INVESTIGATION: {
    title: 'Suspicious Network Connection Investigation',
    playbook_ids: ['LINUX.NETWORK.SOCKETS', 'LINUX.NETWORK.CONNECTIONS', 'LINUX.NETWORK.CONNECTION_HISTORY'],
    investigation_goal: 'Enumerate and validate network connections associated with the suspect process.',
    adapter_type: 'HOST_DISPATCH',
    is_synthetic_safe: false,
    risks: ['Connection may be closed by the time playbook runs'],
    limitations: ['No payload inspection allowed at L0'],
    applicable_policy: 'SEC-POL-NETWORK-L0',
  },
  SENSITIVE_FILE_ACCESS_INVESTIGATION: {
    title: 'Sensitive File Access Investigation',
    playbook_ids: ['LINUX.FILE.METADATA', 'LINUX.FILE.ACCESS_HISTORY'],
    investigation_goal: 'Confirm access to sensitive file paths and assess exposure scope.',
    adapter_type: 'HOST_DISPATCH',
    is_synthetic_safe: false,
    risks: ['File metadata only; no content transfer'],
    limitations: ['Cannot verify file contents at L0'],
    applicable_policy: 'SEC-POL-FILE-ACCESS-L0',
  },
  CONTAINER_BOUNDARY_INVESTIGATION: {
    title: 'Container Namespace Boundary Investigation',
    playbook_ids: ['LINUX.CONTAINER.NAMESPACES', 'LINUX.CONTAINER.MOUNTS'],
    investigation_goal: 'Determine whether the process has crossed container isolation boundaries.',
    adapter_type: 'HOST_DISPATCH',
    is_synthetic_safe: false,
    risks: ['Namespace comparison requires PID 1 access'],
    limitations: ['Escape confirmation requires L1 or higher'],
    applicable_policy: 'SEC-POL-CONTAINER-L0',
  },
  CREDENTIAL_ACCESS_INVESTIGATION: {
    title: 'Credential File Access Investigation',
    playbook_ids: ['LINUX.FILE.METADATA', 'LINUX.FILE.ACCESS_HISTORY'],
    investigation_goal: 'Assess unauthorized access to credential and key material.',
    adapter_type: 'HOST_DISPATCH',
    is_synthetic_safe: false,
    risks: ['Credential file contents not transferred'],
    limitations: ['Cannot confirm key material was read at L0'],
    applicable_policy: 'SEC-POL-CREDENTIAL-L0',
  },
  EVIDENCE_INTEGRITY_INVESTIGATION: {
    title: 'Evidence Integrity & Chain Recomputation',
    playbook_ids: ['CLOUD.EVIDENCE.CHAIN_RECOMPUTE'],
    investigation_goal: 'Review the links and hashes received by Cloud. Full chain recomputation requires every original canonical ledger record.',
    adapter_type: 'CLOUD_LOCAL',
    is_synthetic_safe: true,
    risks: [],
    limitations: ['Agent-reported hashes alone cannot independently verify the host ledger; incomplete input must not be labeled VERIFIED'],
    applicable_policy: 'SEC-POL-EVIDENCE-INTEGRITY',
  },
  CLOUD_FIXTURE_VALIDATION: {
    title: 'Synthetic Fixture Consistency Validation',
    playbook_ids: ['CLOUD.FIXTURE.VALIDATE'],
    investigation_goal: 'Validate structure and normalization of an explicitly marked synthetic fixture; this does not verify a real host.',
    adapter_type: 'CLOUD_LOCAL',
    is_synthetic_safe: true,
    risks: [],
    limitations: ['Only applicable to explicitly classified synthetic fixtures'],
    applicable_policy: 'SEC-POL-FIXTURE-VALIDATION',
  },
  SENSOR_HEALTH_INVESTIGATION: {
    title: 'Sensor Continuity & Observability Audit',
    playbook_ids: ['CLOUD.RUNTIME.OBSERVABILITY_REVIEW'],
    investigation_goal: 'Audit sensor heartbeats, telemetry continuity, and loss counters previously reported by Runtime.',
    adapter_type: 'CLOUD_LOCAL',
    is_synthetic_safe: true,
    risks: [],
    limitations: ['Evaluates transmitted telemetry; does not query live host daemon'],
    applicable_policy: 'SEC-POL-SENSOR-HEALTH',
  },
};

// ---- Credential / sensitive path patterns ----
const CREDENTIAL_PATTERNS = [
  '/etc/shadow', '/etc/passwd', '/.ssh/', '.pem', '.key', 'id_rsa', 'authorized_keys',
];
const SENSITIVE_PATH_PATTERNS = [
  '/proc/', '/etc/shadow', '/etc/passwd', '~/.ssh', '/.ssh/', '/root/', '.pem', '.key', 'id_rsa',
];
const CONTAINER_ESCAPE_PATH = '/proc/1/root';
const CONTAINER_PATH_PATTERNS = ['/proc/', '/proc/1/root'];

function pathMatchesAny(paths: string[], patterns: string[]): boolean {
  return paths.some(p => patterns.some(pat => p.includes(pat)));
}

function buildRecommendation(
  packageId: InvestigationPackageId,
  priority: 'P0' | 'P1' | 'P2',
  justification: string[],
  extracted_params: Record<string, unknown>,
  missing_params: string[],
  conflicting_params: string[],
): InvestigationRecommendation {
  const meta = PACKAGE_META[packageId];
  return {
    recommendation_id: `rec_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
    package_id: packageId,
    package_title: meta.title,
    playbook_ids: meta.playbook_ids,
    investigation_goal: meta.investigation_goal,
    evidence_justification: justification,
    extracted_params,
    missing_params,
    conflicting_params,
    authorization_level: 'L0_PASSIVE_READ',
    risks: meta.risks,
    limitations: meta.limitations,
    applicable_policy: meta.applicable_policy,
    is_synthetic_safe: meta.is_synthetic_safe,
    adapter_type: meta.adapter_type,
    priority,
  };
}

export function generateInvestigationPlan(params: {
  incident_id: string;
  extracted: ExtractedForensicParameters;
  analysis_result?: Record<string, unknown> | null;
}): InvestigationPlan {
  const { incident_id, extracted, analysis_result } = params;
  const recommendations: InvestigationRecommendation[] = [];
  const suppressed: { package_id: InvestigationPackageId; reason: string }[] = [];

  const filePaths = extracted.file_paths.value;
  const destIps = extracted.destination_ips.value;

  // ---- Missing fields tracking ----
  const missing_fields: string[] = [];
  if (extracted.host_id.provenance === 'UNKNOWN') missing_fields.push('host_id');
  if (extracted.boot_id.provenance === 'UNKNOWN') missing_fields.push('boot_id');
  if (extracted.exec_ids.value.length === 0) missing_fields.push('exec_id');

  // ---- Rule 1: Process identity conflict ----
  const hasIdConflict =
    extracted.pid_conflicts.length > 0 ||
    (Array.isArray(analysis_result?.correlations) &&
      (analysis_result!.correlations as Record<string, unknown>[]).some(
        (c: Record<string, unknown>) => c.attribution_scope === 'PROCESS_IDENTITY_CONFLICT'
      ));

  if (hasIdConflict) {
    const justification: string[] = [];
    if (extracted.pid_conflicts.length > 0) {
      justification.push(`${extracted.pid_conflicts.length} PID conflict(s) detected`);
    }
    recommendations.push(buildRecommendation(
      'PROCESS_IDENTITY_INVESTIGATION', 'P0',
      justification.length ? justification : ['Attribution scope PROCESS_IDENTITY_CONFLICT from analysis'],
      {
        exec_ids: extracted.exec_ids.value,
        host_pids: extracted.host_pids.value,
        boot_id: extracted.boot_id.value,
      },
      extracted.boot_id.provenance === 'UNKNOWN' ? ['boot_id'] : [],
      extracted.exec_ids.provenance === 'CONFLICTING' ? ['exec_ids'] : [],
    ));
  }

  // ---- Rule 2: Network events ----
  const networkEventTypes = ['NETWORK_CONNECT', 'NETWORK_CONNECT_ATTEMPT', 'NETWORK_SEND_RESULT'];
  const hasNetworkEvent = extracted.event_types.some(et => networkEventTypes.includes(et));
  if (hasNetworkEvent) {
    recommendations.push(buildRecommendation(
      'SUSPICIOUS_NETWORK_INVESTIGATION', 'P1',
      [`Network event types observed: ${extracted.event_types.filter(et => networkEventTypes.includes(et)).join(', ')}`],
      {
        destination_ips: destIps,
        destination_ports: extracted.destination_ports.value,
        host_pids: extracted.host_pids.value,
      },
      destIps.length === 0 ? ['destination_ip'] : [],
      extracted.destination_ips.provenance === 'CONFLICTING' ? ['destination_ips'] : [],
    ));
  }

  // ---- Rule 3: Sensitive file access ----
  const hasSensitiveFile = pathMatchesAny(filePaths, SENSITIVE_PATH_PATTERNS);
  if (hasSensitiveFile) {
    recommendations.push(buildRecommendation(
      'SENSITIVE_FILE_ACCESS_INVESTIGATION', 'P1',
      [`Sensitive file path(s) observed: ${filePaths.filter(p => SENSITIVE_PATH_PATTERNS.some(pat => p.includes(pat))).join(', ')}`],
      { file_paths: filePaths, host_pids: extracted.host_pids.value },
      [],
      [],
    ));
  }

  // ---- Rule 4: Container boundary ----
  const hasProc1Root = filePaths.some(p => p.includes(CONTAINER_ESCAPE_PATH));
  const hasContainerPath = pathMatchesAny(filePaths, CONTAINER_PATH_PATTERNS);
  if (hasProc1Root || hasContainerPath) {
    const priority: 'P0' | 'P1' = hasProc1Root ? 'P0' : 'P1';
    recommendations.push(buildRecommendation(
      'CONTAINER_BOUNDARY_INVESTIGATION', priority,
      [`Container namespace path detected: ${filePaths.filter(p => CONTAINER_PATH_PATTERNS.some(pat => p.includes(pat))).join(', ')}`],
      { file_paths: filePaths, host_pids: extracted.host_pids.value },
      [],
      [],
    ));
  }

  // ---- Rule 5: Credential access ----
  const hasCredentialPath = pathMatchesAny(filePaths, CREDENTIAL_PATTERNS);
  if (hasCredentialPath) {
    recommendations.push(buildRecommendation(
      'CREDENTIAL_ACCESS_INVESTIGATION', 'P0',
      [`Credential file path(s) observed: ${filePaths.filter(p => CREDENTIAL_PATTERNS.some(pat => p.includes(pat))).join(', ')}`],
      { file_paths: filePaths, host_pids: extracted.host_pids.value },
      [],
      [],
    ));
  }

  // ---- Rule 6: Always include SENSOR_HEALTH and EVIDENCE_INTEGRITY ----
  recommendations.push(buildRecommendation(
    'EVIDENCE_INTEGRITY_INVESTIGATION', 'P2',
    ['Always included to review the evidence links and hashes received by Cloud; full recomputation requires the complete canonical ledger segment'],
    { incident_id, scenario_id: extracted.scenario_id },
    [],
    [],
  ));
  if (extracted.is_synthetic) {
    recommendations.push(buildRecommendation(
      'CLOUD_FIXTURE_VALIDATION', 'P2',
      ['Explicitly classified synthetic fixture; validate fixture structure and normalization only'],
      { incident_id, scenario_id: extracted.scenario_id },
      [],
      [],
    ));
  }
  recommendations.push(buildRecommendation(
    'SENSOR_HEALTH_INVESTIGATION', 'P2',
    ['Always included to validate sensor continuity'],
    { host_id: extracted.host_id.value },
    [],
    [],
  ));

  // ---- Rule 7: Synthetic mode — suppress HOST_DISPATCH ----
  const synthetic_mode_active = extracted.is_synthetic;
  const finalRecommendations: InvestigationRecommendation[] = [];

  if (synthetic_mode_active) {
    for (const rec of recommendations) {
      if (rec.adapter_type === 'HOST_DISPATCH') {
        suppressed.push({
          package_id: rec.package_id,
          reason: 'Synthetic incident: HOST_DISPATCH playbooks suppressed',
        });
      } else {
        finalRecommendations.push(rec);
      }
    }
  } else {
    finalRecommendations.push(...recommendations);
  }

  // Count identity conflicts
  const identityConflicts = extracted.exec_ids.provenance === 'CONFLICTING' ? 1 : 0;

  return {
    plan_id: `plan_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
    incident_id,
    generated_at: new Date().toISOString(),
    is_synthetic: extracted.is_synthetic,
    synthetic_mode_active,
    recommendations: finalRecommendations,
    suppressed_packages: suppressed,
    extraction_summary: {
      total_events: extracted.timestamps.value.length || 0,
      pid_conflicts: extracted.pid_conflicts.length,
      identity_conflicts: identityConflicts,
      missing_fields,
    },
  };
}
