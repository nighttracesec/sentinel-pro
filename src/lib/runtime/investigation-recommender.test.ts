import { describe, expect, it } from 'vitest';
import { generateInvestigationPlan } from './investigation-recommender';
import { extractForensicParameters } from './evidence-extractor';
import type { ExtractedForensicParameters } from './evidence-extractor';

function makeBaseExtracted(overrides: Partial<ExtractedForensicParameters> = {}): ExtractedForensicParameters {
  return {
    host_id: { value: 'host-test', provenance: 'EXTRACTED_FROM_EVENT', source_events: ['source'] },
    boot_id: { value: 'boot-test', provenance: 'EXTRACTED_FROM_EVENT', source_events: ['source'] },
    exec_ids: { value: ['exec_abc'], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    parent_exec_ids: { value: ['exec_000'], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    host_pids: { value: [1234], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    container_pids: { value: [5], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    ppids: { value: [1], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    binaries: { value: ['/usr/bin/curl'], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    file_paths: { value: [], provenance: 'UNKNOWN', source_events: [] },
    destination_ips: { value: [], provenance: 'UNKNOWN', source_events: [] },
    destination_ports: { value: [], provenance: 'UNKNOWN', source_events: [] },
    timestamps: { value: ['2024-01-01T00:00:00Z'], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    pid_conflicts: [],
    event_types: [],
    is_synthetic: false,
    synthetic_reason: null,
    scenario_id: null,
    ...overrides,
  };
}

describe('investigation-recommender', () => {
  it('synthetic incident gets only CLOUD_LOCAL recommendations', () => {
    const extracted = makeBaseExtracted({
      is_synthetic: true,
      event_types: ['NETWORK_CONNECT'],
      destination_ips: { value: ['192.0.2.1'], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    });
    const plan = generateInvestigationPlan({ incident_id: 'inc_syn_001', extracted });

    expect(plan.is_synthetic).toBe(true);
    expect(plan.synthetic_mode_active).toBe(true);

    for (const rec of plan.recommendations) {
      expect(rec.adapter_type).toBe('CLOUD_LOCAL');
    }

    // HOST_DISPATCH should be suppressed
    expect(plan.suppressed_packages.length).toBeGreaterThan(0);
  });

  it('identity conflict triggers PROCESS_IDENTITY_INVESTIGATION', () => {
    const extracted = makeBaseExtracted({
      pid_conflicts: [{
        exec_id: 'exec_abc',
        pids_observed: [1000, 2000],
        event_indices: [0, 1],
        field_paths: ['observations[0].event.process_identity.pid', 'observations[1].event.process_identity.pid'],
        conflict_description: 'exec_id maps to 2 PIDs',
      }],
    });

    const plan = generateInvestigationPlan({ incident_id: 'inc_pid_001', extracted });
    const recs = plan.recommendations.map(r => r.package_id);
    expect(recs).toContain('PROCESS_IDENTITY_INVESTIGATION');

    const pidRec = plan.recommendations.find(r => r.package_id === 'PROCESS_IDENTITY_INVESTIGATION');
    expect(pidRec?.priority).toBe('P0');
  });

  it('network event triggers SUSPICIOUS_NETWORK_INVESTIGATION', () => {
    const extracted = makeBaseExtracted({
      event_types: ['NETWORK_CONNECT'],
      destination_ips: { value: ['10.0.0.1'], provenance: 'EXTRACTED_FROM_EVENT', source_events: ['0'] },
    });

    const plan = generateInvestigationPlan({ incident_id: 'inc_net_001', extracted });
    const recs = plan.recommendations.map(r => r.package_id);
    expect(recs).toContain('SUSPICIOUS_NETWORK_INVESTIGATION');

    const netRec = plan.recommendations.find(r => r.package_id === 'SUSPICIOUS_NETWORK_INVESTIGATION');
    expect(netRec?.priority).toBe('P1');
  });

  it('/proc/1/root path triggers CONTAINER_BOUNDARY_INVESTIGATION at P0', () => {
    const extracted = makeBaseExtracted({
      file_paths: {
        value: ['/proc/1/root/etc/passwd'],
        provenance: 'EXTRACTED_FROM_EVENT',
        source_events: ['0'],
      },
    });

    const plan = generateInvestigationPlan({ incident_id: 'inc_ctr_001', extracted });
    const containerRec = plan.recommendations.find(r => r.package_id === 'CONTAINER_BOUNDARY_INVESTIGATION');
    expect(containerRec).toBeDefined();
    expect(containerRec?.priority).toBe('P0');
  });

  it('credential path triggers CREDENTIAL_ACCESS_INVESTIGATION at P0', () => {
    const extracted = makeBaseExtracted({
      file_paths: {
        value: ['/etc/shadow'],
        provenance: 'EXTRACTED_FROM_EVENT',
        source_events: ['0'],
      },
    });

    const plan = generateInvestigationPlan({ incident_id: 'inc_cred_001', extracted });
    const credRec = plan.recommendations.find(r => r.package_id === 'CREDENTIAL_ACCESS_INVESTIGATION');
    expect(credRec).toBeDefined();
    expect(credRec?.priority).toBe('P0');
  });

  it('plan always includes SENSOR_HEALTH and EVIDENCE_INTEGRITY', () => {
    const extracted = makeBaseExtracted();
    const plan = generateInvestigationPlan({ incident_id: 'inc_always_001', extracted });

    const recs = plan.recommendations.map(r => r.package_id);
    expect(recs).toContain('SENSOR_HEALTH_INVESTIGATION');
    expect(recs).toContain('EVIDENCE_INTEGRITY_INVESTIGATION');

    const sensorRec = plan.recommendations.find(r => r.package_id === 'SENSOR_HEALTH_INVESTIGATION');
    const evidenceRec = plan.recommendations.find(r => r.package_id === 'EVIDENCE_INTEGRITY_INVESTIGATION');
    expect(sensorRec?.priority).toBe('P2');
    expect(evidenceRec?.priority).toBe('P2');
  });
});
