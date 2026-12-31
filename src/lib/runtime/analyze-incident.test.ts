import { describe, expect, it } from 'vitest';
import { analyzeRuntimeIncident } from './analyze-incident';

const incident = {
  id: 'cloud-id',
  client_incident_id: 'inc_test',
  rule_id: 'FILE_AND_NETWORK_SIGNAL',
  severity: 'HIGH',
  containment_level: 'R0',
  containment_status: 'OBSERVED',
  evidence_record_hash: 'a'.repeat(64),
  sanitized_envelope: {
    source: { event_keys: ['b'.repeat(64)] },
    decision: { rationale: 'Runtime-reported sequence', requested_action: 'REQUEST_MORE_TELEMETRY' },
    observations: [
      { event: { event_type: 'FILE_OPEN_ATTEMPT', source_event_key: 'b'.repeat(64), payload: { path: '/srv/private.dat' } }, ledger_proof: { record_hash: 'c'.repeat(64) } },
      { event: { event_type: 'NETWORK_SEND_ATTEMPT', payload: { destination_ip: '203.0.113.10', destination_port: 443 } }, ledger_proof: { record_hash: 'd'.repeat(64) } },
    ],
    containment: {},
  },
};

describe('analyzeRuntimeIncident', () => {
  it('separates agent-reported facts from conclusions and limitations', () => {
    const result = analyzeRuntimeIncident(incident);
    expect(result.assessment).toBe('INSUFFICIENT_EVIDENCE_FOR_COMPROMISE');
    const eventFacts = result.facts.filter(fact => fact.basis === 'AGENT_REPORTED_EVENT');
    expect(eventFacts[0].statement.toLowerCase()).toContain('file-open attempt');
    expect(eventFacts[1].statement.toLowerCase()).toContain('network-send attempt');
    expect(result.correlations).toHaveLength(0);
    expect(result.summary).not.toContain('confirmed compromise');
    expect(result.limitations.some(item => String(item).includes('does not by itself establish attacker intent'))).toBe(true);
    expect(result.execution_performed).toBe(false);
    expect(result.external_intelligence_queried).toBe(false);
  });

  it('does not claim remote receipt for a positive local send result', () => {
    const withSendResult = {
      ...incident,
      sanitized_envelope: {
        ...incident.sanitized_envelope,
        observations: [{ event: { event_type: 'NETWORK_SEND_RESULT', payload: { return_code: 4096 } }, ledger_proof: {} }],
      },
    };
    const result = analyzeRuntimeIncident(withSendResult);
    const sendFact = result.facts.find(fact => fact.basis === 'AGENT_REPORTED_EVENT');
    expect(sendFact?.statement).toContain('local network stack accepted 4096 bytes');
    expect(sendFact?.statement).toContain('remote receipt is not established');
  });

  it('bounds generated analysis for oversized event lists and attacker-controlled strings', () => {
    const observations = Array.from({ length: 80 }, (_, index) => ({
      event: {
        event_type: 'FILE_OPEN_ATTEMPT',
        payload: { path: `/srv/${'x'.repeat(2000)}-${index}` },
      },
      ledger_proof: { record_hash: 'c'.repeat(64) },
    }));
    const result = analyzeRuntimeIncident({
      ...incident,
      sanitized_envelope: { observations },
    });
    expect(result.observation_count_reported).toBe(80);
    expect(result.observation_count_analyzed).toBe(32);
    expect(result.truncated).toBe(true);
    expect(result.facts).toHaveLength(32);
    expect(JSON.stringify(result).length).toBeLessThan(32768);
  });

  it('analyzes a same-process sensitive-path attempt followed by loopback connect without claiming exfiltration', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'SUSPICIOUS_EXFILTRATION_SEQUENCE',
      sanitized_envelope: {
        source: { host_id: 'host-lab', boot_id: 'boot-lab' },
        decision: { observability_state: 'DEGRADED', rationale: 'Sensitive file access followed by network attempt' },
        observations: [
          {
            sequence: 3878,
            event: {
              event_type: 'FILE_OPEN_ATTEMPT', source_event_key: 'd'.repeat(64),
              timestamps: { source_timestamp: '1794209206366192192' },
              host_identity: { host_id: 'host-lab', boot_id: 'boot-lab' },
              process_identity: { exec_id: 'exec-lab', pid: 3690, process_start_time: '1794209205908984122', executable_path: '/usr/bin/python3' },
              payload: { path: '/proc/self/root/etc/shadow' },
            },
            ledger_proof: { record_hash: 'e'.repeat(64) },
          },
          {
            sequence: 3897,
            event: {
              event_type: 'NETWORK_CONNECT_ATTEMPT', source_event_key: 'f'.repeat(64),
              timestamps: { source_timestamp: '1794209206448894816' },
              host_identity: { host_id: 'host-lab', boot_id: 'boot-lab' },
              process_identity: { exec_id: 'exec-lab', pid: 3690, process_start_time: '1794209205908984122', executable_path: '/usr/bin/python3' },
              payload: { destination_ip: '127.0.0.1', destination_port: 18080 },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
        ],
      },
    });
    expect(result.analyzer_version).toBe('runtime-evidence-analysis-v5.1');
    expect(result.assessment).toBe('SUSPICIOUS_LOCAL_SEQUENCE_UNCONFIRMED');
    expect(result.assessment_label).toContain('local loopback activity');
    expect(result.correlations).toHaveLength(1);
    expect(result.correlations[0].basis).toBe('SAME_HOST_BOOT_PROCESS_IDENTITY_AND_SOURCE_TIMESTAMP_ORDER');
    expect(result.correlations[0].statement).toContain('127.0.0.1:18080');
    expect(result.correlations[0].statement).toContain('does not prove file contents were read or transferred');
    expect(result.correlations[0].destination_scope).toBe('LOOPBACK');
    expect(result.correlations[0].external_communication_established).toBe(false);
    expect(result.attack_technique_candidates.map(item => item.technique_id)).toEqual(['T1003.008']);
    expect(result.mappings_withheld.some(item => item.technique_id === 'T1005')).toBe(true);
    expect(result.mappings_withheld.some(item => item.technique_id === 'T1041')).toBe(true);
    expect(result.evidence_quality.runtime_observability_state).toBe('DEGRADED');
    expect(result.investigation_hypotheses).toHaveLength(2);
    expect(result.operator_actions.some(item => item.command === "ss -ltnp 'sport = :18080'")).toBe(true);
    expect(result.timing.sla_measurement).toBe(false);
  });

  it('correlates sensitive-file activity in an exited child to its direct parent network attempt', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'SUSPICIOUS_EXFILTRATION_SEQUENCE',
      sanitized_envelope: {
        source: { host_id: 'host-lab', boot_id: 'boot-lab' },
        decision: { observability_state: 'HEALTHY', rationale: 'Sensitive file access followed by network attempt' },
        observations: [
          {
            sequence: 3796,
            event: {
              event_type: 'FILE_OPEN_ATTEMPT', source_event_key: 'd'.repeat(64),
              timestamps: { source_timestamp: '1794209205839000000' },
              host_identity: { host_id: 'host-lab', boot_id: 'boot-lab' },
              process_identity: { exec_id: 'exec-cat-child', parent_exec_id: 'exec-python-parent', pid: 3689, executable_path: '/bin/cat' },
              payload: { path: '/etc/shadow' },
            },
            ledger_proof: { record_hash: 'e'.repeat(64) },
          },
          {
            sequence: 3811,
            event: {
              event_type: 'NETWORK_CONNECT_ATTEMPT', source_event_key: 'f'.repeat(64),
              timestamps: { source_timestamp: '1794209215330000000' },
              host_identity: { host_id: 'host-lab', boot_id: 'boot-lab' },
              process_identity: { exec_id: 'exec-python-parent', pid: 3687, executable_path: '/usr/bin/python3' },
              payload: { destination_ip: '127.0.0.1', destination_port: 18080 },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
        ],
      },
    });
    expect(result.assessment).toBe('SUSPICIOUS_LOCAL_SEQUENCE_UNCONFIRMED');
    expect(result.correlations).toHaveLength(1);
    expect(result.correlations[0].label).toBe('SENSITIVE_FILE_CHILD_THEN_NETWORK_PARENT');
    expect(result.correlations[0].basis).toBe('DIRECT_PARENT_EXEC_ID_AND_HOST_BOOT_AND_SOURCE_TIMESTAMP_ORDER');
    expect(result.correlations[0].attribution_scope).toBe('DIRECT_PARENT_CHILD');
    expect(result.correlations[0].file_process).toMatchObject({ pid: 3689, exec_id: 'exec-cat-child', executable_path: '/bin/cat' });
    expect(result.correlations[0].network_process).toMatchObject({ pid: 3687, exec_id: 'exec-python-parent', executable_path: '/usr/bin/python3' });
    expect(result.correlations[0].statement).toContain('exact parent_exec_id');
    expect(result.correlations[0].statement).toContain('does not prove file contents were read or transferred');
    expect(result.attack_technique_candidates.map(item => item.technique_id)).toEqual(['T1003.008']);
  });

  it('does not attribute a file and network sequence to an unrelated process or a different boot', () => {
    const observations = [
      {
        event: {
          event_type: 'FILE_OPEN_ATTEMPT', source_event_key: 'd'.repeat(64),
          timestamps: { source_timestamp: '1794209205839000000' },
          host_identity: { host_id: 'host-lab', boot_id: 'boot-lab' },
          process_identity: { exec_id: 'exec-cat-child', parent_exec_id: 'exec-real-parent', pid: 3689 },
          payload: { path: '/etc/shadow' },
        }, ledger_proof: {},
      },
      {
        event: {
          event_type: 'NETWORK_CONNECT_ATTEMPT', source_event_key: 'f'.repeat(64),
          timestamps: { source_timestamp: '1794209215330000000' },
          host_identity: { host_id: 'host-lab', boot_id: 'boot-other' },
          process_identity: { exec_id: 'exec-other-process', pid: 3687 },
          payload: { destination_ip: '127.0.0.1', destination_port: 18080 },
        }, ledger_proof: {},
      },
    ];
    const result = analyzeRuntimeIncident({ ...incident, sanitized_envelope: { observations } });
    expect(result.correlations).toHaveLength(0);
    expect(result.assessment).toBe('INSUFFICIENT_EVIDENCE_FOR_COMPROMISE');
  });

  it('does not dress an unattached Runtime claim as an evidence analysis', () => {
    const result = analyzeRuntimeIncident({ ...incident, sanitized_envelope: { observations: [], decision: { rationale: 'Rule fired' } } });
    expect(result.assessment).toBe('CLAIM_WITHOUT_EVENT_EVIDENCE');
    expect(result.evidence_quality.rating).toBe('NO_EVENT_EVIDENCE');
    expect(result.timeline).toHaveLength(0);
    expect(result.attack_technique_candidates).toHaveLength(0);
    expect(result.summary).toContain('attached no source event records');
  });

  it('shows a process-rate incident as one reported execution without asserting malicious activity', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'RUNTIME_PROCESS_EXEC',
      severity: 'HIGH',
      sanitized_envelope: {
        decision: { rationale: 'Statistical anomaly in process creation rate (3.3 events/s vs baseline 0.86 events/s, Z=3.54)', observability_state: 'DEGRADED' },
        observations: [{
          sequence: 4691,
          event: {
            event_type: 'PROCESS_EXEC', source_event_key: 'a'.repeat(64),
            timestamps: { source_timestamp: '1794209613685460262' },
            process_identity: { pid: 4114, exec_id: 'exec-sed', executable_path: '/usr/bin/sed' },
          },
          execution_context: { command_display: '/usr/bin/sed -n 1,6p' },
          ledger_proof: { record_hash: 'b'.repeat(64) },
        }],
      },
    });
    expect(result.assessment).toBe('INSUFFICIENT_EVIDENCE_FOR_COMPROMISE');
    expect(result.timeline[0].description).toContain('/usr/bin/sed -n 1,6p');
    expect(result.runtime_decision.rationale).toContain('3.3 events/s');
    expect(result.attack_technique_candidates).toHaveLength(0);
    expect(result.summary).toContain('agent-reported');
  });

  it('maps MITRE ATT&CK techniques for SSH key theft and network connect', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'SUSPICIOUS_EXFILTRATION_SEQUENCE',
      sanitized_envelope: {
        source: { host_id: 'host-lab', boot_id: 'boot-lab' },
        decision: { rationale: 'SSH key access followed by outbound connection' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'PROCESS_EXEC',
              process_identity: { pid: 13400, executable_path: '/usr/bin/deploy_worker', boot_id: 'boot-lab', exec_id: 'exec-1' },
              payload: { binary: '/usr/bin/deploy_worker' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
          {
            sequence: 2,
            event: {
              event_type: 'FILE_READ',
              process_identity: { pid: 13400, boot_id: 'boot-lab', exec_id: 'exec-1' },
              payload: { path: '/home/deploy/.ssh/id_rsa' },
            },
            ledger_proof: { record_hash: '2'.repeat(64) },
          },
          {
            sequence: 3,
            event: {
              event_type: 'NETWORK_CONNECT',
              process_identity: { pid: 13400, boot_id: 'boot-lab', exec_id: 'exec-1' },
              payload: { destination_ip: '203.0.113.50', destination_port: 2222 },
            },
            ledger_proof: { record_hash: '3'.repeat(64) },
          },
        ],
      },
    });
    const techniqueIds = result.attack_technique_candidates.map(t => t.technique_id);
    expect(techniqueIds).toContain('T1552.004'); // Private Keys
    expect(techniqueIds).toContain('T1005');     // Data from Local System
  });

  it('maps MITRE ATT&CK techniques for container escape to host shadow', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'SUSPICIOUS_EXFILTRATION_SEQUENCE',
      sanitized_envelope: {
        source: { host_id: 'host-lab', boot_id: 'boot-lab' },
        decision: { rationale: 'Container breakout to host shadow' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'FILE_READ',
              process_identity: { pid: 14200, boot_id: 'boot-lab', exec_id: 'exec-escape' },
              payload: { path: '/proc/1/root/etc/shadow' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
        ],
      },
    });
    const techniqueIds = result.attack_technique_candidates.map(t => t.technique_id);
    expect(techniqueIds).toContain('T1003.008'); // Credential dumping
    expect(techniqueIds).toContain('T1611');     // Escape to host
    expect(techniqueIds).toContain('T1005');     // Data from local system
  });

  it('maps MITRE ATT&CK technique T1548 for capability check', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'CAPABILITY_CHECK_OBSERVED',
      sanitized_envelope: {
        source: { host_id: 'host-lab', boot_id: 'boot-lab' },
        decision: { rationale: 'Privilege escalation capability check' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'CAPABILITY_CHECK',
              process_identity: { pid: 10420, boot_id: 'boot-lab', exec_id: 'exec-cap' },
              payload: { capability_name: 'CAP_SETUID' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
        ],
      },
    });
    const techniqueIds = result.attack_technique_candidates.map(t => t.technique_id);
    expect(techniqueIds).toContain('T1548');
  });

  it('maps MITRE ATT&CK techniques T1059 and T1071 for reverse shell sequence', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'SUSPICIOUS_NETWORK_AND_SHELL_SEQUENCE',
      sanitized_envelope: {
        source: { host_id: 'host-lab', boot_id: 'boot-lab' },
        decision: { rationale: 'Shell spawned and outbound connection' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'PROCESS_EXEC',
              process_identity: { pid: 10420, executable_path: '/bin/bash', boot_id: 'boot-lab', exec_id: 'exec-sh' },
              payload: { binary: '/bin/bash' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
          {
            sequence: 2,
            event: {
              event_type: 'NETWORK_CONNECT',
              process_identity: { pid: 10420, boot_id: 'boot-lab', exec_id: 'exec-sh' },
              payload: { destination_ip: '185.220.101.5', destination_port: 443 },
            },
            ledger_proof: { record_hash: '2'.repeat(64) },
          },
        ],
      },
    });
    const techniqueIds = result.attack_technique_candidates.map(t => t.technique_id);
    expect(techniqueIds).toContain('T1059.004');
    expect(techniqueIds).toContain('T1071');
  });

  it('detects PROCESS_IDENTITY_CONFLICT when events share exec_id but report conflicting PIDs (Case A: container_agent)', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'SUSPICIOUS_EXFILTRATION_SEQUENCE',
      sanitized_envelope: {
        source: { host_id: 'host-1', boot_id: 'boot-1' },
        decision: { rationale: 'Suspicious sequence' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'PROCESS_EXEC',
              process_identity: { pid: 14200, ppid: 14100, exec_id: 'exec_agent_200', host_id: 'host-1', boot_id: 'boot-1' },
              payload: { binary: '/usr/local/bin/container_agent' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
          {
            sequence: 2,
            event: {
              event_type: 'FILE_READ',
              process_identity: { pid: 14200, ppid: 10400, exec_id: 'exec_agent_200', host_id: 'host-1', boot_id: 'boot-1' },
              payload: { path: '/proc/1/root/etc/shadow' },
            },
            ledger_proof: { record_hash: '2'.repeat(64) },
          },
          {
            sequence: 3,
            event: {
              event_type: 'NETWORK_CONNECT',
              process_identity: { pid: 10420, ppid: 10400, exec_id: 'exec_agent_200', host_id: 'host-1', boot_id: 'boot-1' },
              payload: { destination_ip: '192.0.2.77', destination_port: 4444 },
            },
            ledger_proof: { record_hash: '3'.repeat(64) },
          },
        ],
      },
    });

    expect(result.assessment).toBe('TEMPORAL_SEQUENCE_WITH_IDENTITY_CONFLICT');
    expect(result.correlations[0].attribution_scope).toBe('PROCESS_IDENTITY_CONFLICT');
    expect(result.correlations[0].statement).toContain('Process identity conflict');
    expect(result.correlations[0].destination_scope).toBe('DOCUMENTATION_BENCHMARK');
    expect(result.correlations[0].address_classification).toBe('TEST-NET-1_DOCUMENTATION_BENCHMARK');
    expect(result.correlations[0].malicious_attribution).toBe('SIMULATED_BENCHMARK_TARGET');
    expect(result.investigation_hypotheses.some(h => h.hypothesis.includes('Synthetic scenario defect'))).toBe(true);
  });

  it('detects PROCESS_IDENTITY_CONFLICT for Case B (deploy_worker) with TEST-NET-3 classification', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'SUSPICIOUS_EXFILTRATION_SEQUENCE',
      sanitized_envelope: {
        source: { host_id: 'host-1', boot_id: 'boot-1' },
        decision: { rationale: 'Suspicious sequence' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'FILE_READ',
              process_identity: { pid: 13400, exec_id: 'exec_worker_400', host_id: 'host-1', boot_id: 'boot-1' },
              payload: { path: '/home/deploy/.ssh/id_rsa' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
          {
            sequence: 2,
            event: {
              event_type: 'NETWORK_CONNECT',
              process_identity: { pid: 10420, exec_id: 'exec_worker_400', host_id: 'host-1', boot_id: 'boot-1' },
              payload: { destination_ip: '203.0.113.50', destination_port: 2222 },
            },
            ledger_proof: { record_hash: '2'.repeat(64) },
          },
        ],
      },
    });

    expect(result.assessment).toBe('TEMPORAL_SEQUENCE_WITH_IDENTITY_CONFLICT');
    expect(result.correlations[0].attribution_scope).toBe('PROCESS_IDENTITY_CONFLICT');
    expect(result.correlations[0].destination_scope).toBe('DOCUMENTATION_BENCHMARK');
    expect(result.correlations[0].address_classification).toBe('TEST-NET-3_DOCUMENTATION_BENCHMARK');
    expect(result.correlations[0].malicious_attribution).toBe('SIMULATED_BENCHMARK_TARGET');
  });

  it('retains T1611 as an INVESTIGATION_HYPOTHESIS with LOW confidence without namespace proof', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      rule_id: 'SUSPICIOUS_EXFILTRATION_SEQUENCE',
      sanitized_envelope: {
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'FILE_READ',
              process_identity: { pid: 14200, exec_id: 'exec-1' },
              payload: { path: '/proc/1/root/etc/shadow' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
        ],
      },
    });

    const t1611 = result.attack_technique_candidates.find(t => t.technique_id === 'T1611');
    expect(t1611).toBeDefined();
    expect(t1611?.status).toBe('INVESTIGATION_HYPOTHESIS');
    expect(t1611?.confidence).toBe('LOW');
    expect(t1611?.required_evidence).toContain('Container namespace isolation metrics');
    expect(t1611?.missing_or_contradictory_evidence).toContain('No container boundary telemetry');
  });

  it('identifies CLOCK_ORDER_INVALID when source timestamp is ahead of Cloud receipt', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      sanitized_envelope: {
        cloud_ingest: { received_at: '2026-11-09T11:55:05.000Z' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'PROCESS_EXEC',
              timestamps: { source_timestamp: '2026-11-09T11:55:07.000Z' }, // 2 seconds in the future
              process_identity: { pid: 1000 },
              payload: { binary: '/bin/ls' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
        ],
      },
    });

    expect(result.timing.clock_comparison).toBe('CLOCK_ORDER_INVALID');
    expect(result.timing.clock_skew_note).toContain('Source timestamp is ahead of Cloud receipt timestamp');
    expect(result.timing.first_event_to_cloud_receipt_ms).toBeNull();
  });

  it('POS-01 & POS-08: generates granular forensic_metrics with 0 causal relations validated and 0 exfiltrations confirmed', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      sanitized_envelope: {
        source: { host_id: 'host-1', boot_id: 'boot-1' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'FILE_READ',
              host_identity: { host_id: 'host-1', boot_id: 'boot-1' },
              process_identity: { host_pid: 14200, exec_id: 'exec-alpha', executable_path: '/bin/cat' },
              payload: { path: '/etc/shadow', bytes_read: 256 },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
          {
            sequence: 2,
            event: {
              event_type: 'NETWORK_CONNECT',
              host_identity: { host_id: 'host-1', boot_id: 'boot-1' },
              process_identity: { host_pid: 14200, exec_id: 'exec-alpha', executable_path: '/bin/cat' },
              payload: { destination_ip: '127.0.0.1', destination_port: 9000 },
            },
            ledger_proof: { record_hash: '2'.repeat(64) },
          },
        ],
      },
    });

    expect(result.forensic_metrics).toBeDefined();
    expect(result.forensic_metrics.events_received).toBe(2);
    expect(result.forensic_metrics.events_analyzed).toBe(2);
    expect(result.forensic_metrics.candidate_temporal_patterns).toBe(1);
    expect(result.forensic_metrics.same_process_attributions).toBe(1);
    expect(result.forensic_metrics.identity_conflicts).toBe(0);
    expect(result.forensic_metrics.causal_relations_validated).toBe(0);
    expect(result.forensic_metrics.exfiltrations_confirmed).toBe(0);
    expect(result.forensic_metrics.response_actions_executed).toBe(0);
  });

  it('POS-02: cleanly handles container_pid vs host_pid without creating false identity conflicts', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      sanitized_envelope: {
        source: { host_id: 'host-node-1', boot_id: 'boot-node-1' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'FILE_READ',
              host_identity: { host_id: 'host-node-1', boot_id: 'boot-node-1' },
              process_identity: { host_pid: 84000, container_pid: 1, pid_namespace_id: 'ns-4026532840', exec_id: 'exec-k8s-pod', executable_path: '/app/server' },
              payload: { path: '/etc/shadow' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
          {
            sequence: 2,
            event: {
              event_type: 'NETWORK_CONNECT',
              host_identity: { host_id: 'host-node-1', boot_id: 'boot-node-1' },
              process_identity: { host_pid: 84000, container_pid: 1, pid_namespace_id: 'ns-4026532840', exec_id: 'exec-k8s-pod', executable_path: '/app/server' },
              payload: { destination_ip: '127.0.0.1', destination_port: 8080 },
            },
            ledger_proof: { record_hash: '2'.repeat(64) },
          },
        ],
      },
    });

    expect(result.correlations[0].attribution_scope).toBe('SAME_PROCESS');
    expect(result.correlations[0].statement).toContain('Container PID 1');
    expect(result.forensic_metrics.identity_conflicts).toBe(0);
  });

  it('POS-04: allows process reparenting (shifting PPID) without breaking SAME_PROCESS identity', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      sanitized_envelope: {
        source: { host_id: 'host-prod', boot_id: 'boot-prod' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'FILE_READ',
              host_identity: { host_id: 'host-prod', boot_id: 'boot-prod' },
              process_identity: { host_pid: 5000, ppid: 4900, exec_id: 'exec-worker-5000', executable_path: '/usr/bin/worker' },
              payload: { path: '/etc/shadow' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
          {
            sequence: 2,
            event: {
              event_type: 'NETWORK_CONNECT',
              host_identity: { host_id: 'host-prod', boot_id: 'boot-prod' },
              process_identity: { host_pid: 5000, ppid: 1, exec_id: 'exec-worker-5000', executable_path: '/usr/bin/worker' }, // reparented to init (PID 1)
              payload: { destination_ip: '127.0.0.1', destination_port: 4444 },
            },
            ledger_proof: { record_hash: '2'.repeat(64) },
          },
        ],
      },
    });

    expect(result.correlations[0].attribution_scope).toBe('SAME_PROCESS');
    expect(result.correlations[0].statement).toContain('reparenting or subreaper context');
    expect(result.forensic_metrics.identity_conflicts).toBe(0);
    expect(result.forensic_metrics.same_process_attributions).toBe(1);
  });

  it('POS-05: dynamically respects custom correlation_window_ms from envelope or decision', () => {
    const fileTime = 1700000000000;
    const netTimeOutOfDefaultWindow = fileTime + 90_000; // 90s later (beyond 60s default)

    // With default window (60s), should NOT correlate
    const defaultResult = analyzeRuntimeIncident({
      ...incident,
      sanitized_envelope: {
        source: { host_id: 'host-prod', boot_id: 'boot-prod' },
        observations: [
          {
            event: {
              event_type: 'FILE_READ',
              timestamps: { source_timestamp: String(fileTime) },
              host_identity: { host_id: 'host-prod', boot_id: 'boot-prod' },
              process_identity: { host_pid: 5000, exec_id: 'exec-1' },
              payload: { path: '/etc/shadow' },
            },
            ledger_proof: {},
          },
          {
            event: {
              event_type: 'NETWORK_CONNECT',
              timestamps: { source_timestamp: String(netTimeOutOfDefaultWindow) },
              host_identity: { host_id: 'host-prod', boot_id: 'boot-prod' },
              process_identity: { host_pid: 5000, exec_id: 'exec-1' },
              payload: { destination_ip: '127.0.0.1', destination_port: 80 },
            },
            ledger_proof: {},
          },
        ],
      },
    });
    expect(defaultResult.correlations).toHaveLength(0);

    // With dynamic window 120_000 ms, SHOULD correlate
    const dynamicResult = analyzeRuntimeIncident({
      ...incident,
      sanitized_envelope: {
        source: { host_id: 'host-prod', boot_id: 'boot-prod' },
        decision: { correlation_window_ms: 120_000 },
        observations: [
          {
            event: {
              event_type: 'FILE_READ',
              timestamps: { source_timestamp: String(fileTime) },
              host_identity: { host_id: 'host-prod', boot_id: 'boot-prod' },
              process_identity: { host_pid: 5000, exec_id: 'exec-1' },
              payload: { path: '/etc/shadow' },
            },
            ledger_proof: {},
          },
          {
            event: {
              event_type: 'NETWORK_CONNECT',
              timestamps: { source_timestamp: String(netTimeOutOfDefaultWindow) },
              host_identity: { host_id: 'host-prod', boot_id: 'boot-prod' },
              process_identity: { host_pid: 5000, exec_id: 'exec-1' },
              payload: { destination_ip: '127.0.0.1', destination_port: 80 },
            },
            ledger_proof: {},
          },
        ],
      },
    });
    expect(dynamicResult.correlations).toHaveLength(1);
    expect(dynamicResult.correlations[0].attribution_scope).toBe('SAME_PROCESS');
  });

  it('POS-06 & NEG-08: synthetic scenario emits validate_synthetic_fixture and PLAN-REC-01 with null command and NO_HOST_ACTION_EXECUTED', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      containment_level: 'R1',
      containment_status: 'OBSERVE_ONLY',
      sanitized_envelope: {
        synthetic: true,
        scenario_id: 'BENCHMARK_SCENARIO_001',
        source: { host_id: 'host-bench', boot_id: 'boot-bench' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'PROCESS_EXEC',
              host_identity: { host_id: 'host-bench', boot_id: 'boot-bench' },
              process_identity: { host_pid: 14200, exec_id: 'exec-bench-1' },
              payload: { binary: '/bin/bash' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
          {
            sequence: 2,
            event: {
              event_type: 'NETWORK_CONNECT',
              host_identity: { host_id: 'host-bench', boot_id: 'boot-bench' },
              process_identity: { host_pid: 10420, exec_id: 'exec-bench-1' }, // Conflict
              payload: { destination_ip: '192.0.2.1', destination_port: 4444 },
            },
            ledger_proof: { record_hash: '2'.repeat(64) },
          },
        ],
      },
    });

    expect(result.response_mitigation.cloud_assessment.mitigation_status).toBe('NO_HOST_ACTION_EXECUTED');
    expect(result.response_mitigation.action_execution_record.commands_executed).toBe(0);

    const fixtureAction = result.operator_actions.find(a => a.id === 'validate_synthetic_fixture');
    expect(fixtureAction).toBeDefined();
    expect(fixtureAction?.command).toBeNull();
    expect(fixtureAction?.action_type).toBe('VALIDATE_SYNTHETIC_FIXTURE_AND_NORMALIZATION');

    const planItem = result.response_mitigation.recommended_response_plan.find((p: { action_id?: string }) => p.action_id === 'PLAN-REC-01') as { state?: string; governance?: { authorization_level_required?: string } } | undefined;
    expect(planItem).toBeDefined();
    expect(planItem?.state).toBe('RECOMMENDED');
    expect(planItem?.governance?.authorization_level_required).toBe('LEVEL_0_OBSERVE');
  });

  it('POS-07: production SSH key access emits PLAN-REC-02 with prohibited private key rollback', () => {
    const result = analyzeRuntimeIncident({
      ...incident,
      containment_level: 'R0',
      sanitized_envelope: {
        source: { host_id: 'prod-node-1', boot_id: 'boot-prod' },
        observations: [
          {
            sequence: 1,
            event: {
              event_type: 'FILE_READ',
              host_identity: { host_id: 'prod-node-1', boot_id: 'boot-prod' },
              process_identity: { host_pid: 9999, exec_id: 'exec-suspicious' },
              payload: { path: '/home/deploy/.ssh/id_rsa' },
            },
            ledger_proof: { record_hash: '1'.repeat(64) },
          },
        ],
      },
    });

    const credAction = result.operator_actions.find(a => a.id === 'rotate_compromised_credentials');
    expect(credAction).toBeDefined();
    expect(credAction?.caveat).toContain('Strict rollback rule: Reintroducing or restoring the suspected private key as a rollback mechanism is prohibited.');

    const planItem = result.response_mitigation.recommended_response_plan.find((p: { action_id?: string }) => p.action_id === 'PLAN-REC-02') as { category?: string; governance?: { rollback_procedure?: string } } | undefined;
    expect(planItem).toBeDefined();
    expect(planItem?.category).toBe('ERADICATION');
    expect(planItem?.governance?.rollback_procedure).toContain('reintroducing compromised private key is strictly prohibited');
  });
});
