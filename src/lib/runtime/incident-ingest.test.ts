import { describe, expect, it } from 'vitest';
import { normalizeRuntimeIncident, RuntimeIncidentValidationError } from './incident-ingest';

function makeIncident(overrides: Record<string, unknown> = {}) {
  return {
    incident_id: 'inc_test_001',
    idempotency_key: 'a'.repeat(64),
    actor_type: 'WORKLOAD',
    actor_id: 'exec:exec-123',
    rule_id: 'SUSPICIOUS_SEQUENCE',
    severity: 'HIGH',
    containment_level: 'R0',
    containment_status: 'OBSERVED',
    evidence_record_hash: 'b'.repeat(64),
    sanitized_envelope: {
      contract_version: 'sentinel-runtime-incident-v1',
      analysis_status: 'NOT_REQUESTED',
      observations: [{
        event: {
          event_type: 'FILE_OPEN_ATTEMPT',
          source_event_key: 'c'.repeat(64),
          process_identity: { exec_id: 'exec-123', arguments: '--api-key=example', binary_path: '/usr/bin/worker' },
          payload: { filename: '/etc/shadow', password: 'must-not-be-retained' },
        },
      }],
    },
    ...overrides,
  };
}

describe('normalizeRuntimeIncident', () => {
  it('validates, hashes, and redacts sensitive process fields', () => {
    const result = normalizeRuntimeIncident(makeIncident());
    expect(result.payloadSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(result.redactedFieldCount).toBe(2);
    const json = JSON.stringify(result.sanitizedEnvelope);
    expect(json).not.toContain('must-not-be-retained');
    expect(json).not.toContain('--api-key=example');
    expect(json).toContain('/etc/shadow');
  });

  it('retains a redacted command preview but never retains secrets embedded in the preview', () => {
    const body = makeIncident();
    const value = JSON.parse(JSON.stringify(body));
    value.sanitized_envelope.observations[0].execution_context = {
      executable_path: '/usr/bin/curl',
      command_display: '/usr/bin/curl -H "Authorization: Bearer super-secret-token-value" --api-key=another-secret https://alice:password@example.test /mnt/c/Users/sleyt/job.sh',
      arguments_capture_status: 'RAW_STRING_ONLY',
    };
    const result = normalizeRuntimeIncident(value);
    const json = JSON.stringify(result.sanitizedEnvelope);
    const command = (result.sanitizedEnvelope.observations as Array<Record<string, unknown>>)[0];
    const execution = command.execution_context as Record<string, unknown>;
    expect(execution.command_display).toContain('Bearer [REDACTED]');
    expect(execution.command_display).toContain('--api-key=[REDACTED]');
    expect(execution.command_display).toContain('/mnt/c/Users/<user>');
    expect(json).not.toContain('super-secret-token-value');
    expect(json).not.toContain('another-secret');
    expect(json).not.toContain('alice:password');
    expect(json).not.toContain('sleyt');
    expect(result.redactedFieldCount).toBeGreaterThan(2);
  });

  it('produces the same payload digest when object key order changes', () => {
    const original = makeIncident();
    const reordered = {
      sanitized_envelope: original.sanitized_envelope,
      evidence_record_hash: original.evidence_record_hash,
      containment_status: original.containment_status,
      containment_level: original.containment_level,
      severity: original.severity,
      rule_id: original.rule_id,
      actor_id: original.actor_id,
      actor_type: original.actor_type,
      idempotency_key: original.idempotency_key,
      incident_id: original.incident_id,
    };
    expect(normalizeRuntimeIncident(reordered).payloadSha256).toBe(normalizeRuntimeIncident(original).payloadSha256);
  });

  it('rejects missing idempotency keys, invalid hashes, and unknown contracts', () => {
    expect(() => normalizeRuntimeIncident(makeIncident({ idempotency_key: 'bad' }))).toThrow(RuntimeIncidentValidationError);
    expect(() => normalizeRuntimeIncident(makeIncident({ evidence_record_hash: 'not-a-digest' }))).toThrow(RuntimeIncidentValidationError);
    expect(() => normalizeRuntimeIncident(makeIncident({ sanitized_envelope: { contract_version: 'v0' } }))).toThrow('UNSUPPORTED_ENVELOPE_VERSION');
  });

  it('rejects prototype keys in untrusted evidence', () => {
    const body = makeIncident();
    const value = JSON.parse(JSON.stringify(body));
    value.sanitized_envelope.observations[0].event.poison = JSON.parse('{"__proto__":{"polluted":true}}');
    expect(() => normalizeRuntimeIncident(value)).toThrow(RuntimeIncidentValidationError);
  });
});
