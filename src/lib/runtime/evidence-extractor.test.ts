import { describe, expect, it } from 'vitest';
import { extractForensicParameters } from './evidence-extractor';

function makeObs(overrides: Record<string, unknown> = {}) {
  return {
    execution_context: {
      exec_id: 'exec_aaa',
      parent_exec_id: 'exec_000',
      pid: 1234,
      ppid: 100,
      binary: '/usr/bin/curl',
      container_pid: 5,
      ...(overrides.execution_context as Record<string, unknown> ?? {}),
    },
    event: {
      event_type: 'EXEC',
      timestamp: '2024-01-01T00:00:00Z',
      payload: {},
      ...(overrides.event as Record<string, unknown> ?? {}),
    },
  };
}

describe('evidence-extractor', () => {
  it('extracts host_id and boot_id from source', () => {
    const result = extractForensicParameters({
      sanitized_envelope: {
        source: { host_id: 'host-abc', boot_id: 'boot-xyz' },
        observations: [],
      },
    });

    expect(result.host_id.value).toBe('host-abc');
    expect(result.host_id.provenance).toBe('EXTRACTED_FROM_EVENT');
    expect(result.boot_id.value).toBe('boot-xyz');
    expect(result.boot_id.provenance).toBe('EXTRACTED_FROM_EVENT');
  });

  it('detects PID conflict when exec_id maps to two different PIDs', () => {
    const obs1 = makeObs({ execution_context: { exec_id: 'exec_conflict', pid: 1000, ppid: 1, parent_exec_id: 'exec_0' } });
    const obs2 = makeObs({ execution_context: { exec_id: 'exec_conflict', pid: 2000, ppid: 1, parent_exec_id: 'exec_0' } });

    const result = extractForensicParameters({
      sanitized_envelope: {
        source: { host_id: 'h1', boot_id: 'b1' },
        observations: [obs1, obs2],
      },
    });

    expect(result.pid_conflicts).toHaveLength(1);
    expect(result.pid_conflicts[0].exec_id).toBe('exec_conflict');
    expect(result.pid_conflicts[0].pids_observed).toContain(1000);
    expect(result.pid_conflicts[0].pids_observed).toContain(2000);
  });

  it('marks single-event fields as EXTRACTED_FROM_EVENT', () => {
    const obs = makeObs({});

    const result = extractForensicParameters({
      sanitized_envelope: {
        source: {},
        observations: [obs],
      },
    });

    expect(result.exec_ids.provenance).toBe('EXTRACTED_FROM_EVENT');
    expect(result.host_pids.provenance).toBe('EXTRACTED_FROM_EVENT');
    expect(result.binaries.provenance).toBe('EXTRACTED_FROM_EVENT');
  });

  it('marks multi-event agreeing fields as DERIVED_FROM_MULTIPLE_EVENTS', () => {
    const obs1 = makeObs({ execution_context: { exec_id: 'exec_same', pid: 999, ppid: 1, parent_exec_id: 'exec_0' } });
    const obs2 = makeObs({
      execution_context: { exec_id: 'exec_same', pid: 999, ppid: 1, parent_exec_id: 'exec_0' },
      event: { event_type: 'OPEN', timestamp: '2024-01-01T00:00:01Z', payload: {} },
    });

    const result = extractForensicParameters({
      sanitized_envelope: {
        source: {},
        observations: [obs1, obs2],
      },
    });

    // exec_ids has one distinct value across two events
    expect(result.exec_ids.provenance).toBe('DERIVED_FROM_MULTIPLE_EVENTS');
    expect(result.exec_ids.value).toEqual(['exec_same']);
  });

  it('detects synthetic when sanitized_envelope.synthetic === true', () => {
    const result = extractForensicParameters({
      sanitized_envelope: {
        synthetic: true,
        source: { host_id: 'h1', boot_id: 'b1' },
        observations: [],
      },
    });

    expect(result.is_synthetic).toBe(true);
    expect(result.synthetic_reason).toContain('synthetic === true');
  });

  it('does not classify a user-supplied scenario_id as synthetic by itself', () => {
    const result = extractForensicParameters({
      sanitized_envelope: {
        scenario_id: 'scenario_container_escape_001',
        source: { host_id: 'h1', boot_id: 'b1' },
        observations: [],
      },
    });

    expect(result.is_synthetic).toBe(false);
    expect(result.scenario_id).toBe('scenario_container_escape_001');
    expect(result.synthetic_reason).toBeNull();
  });
});
