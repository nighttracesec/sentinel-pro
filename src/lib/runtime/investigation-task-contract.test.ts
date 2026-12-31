import { describe, expect, it } from 'vitest';
import {
  analyzeRuntimeTaskResult,
  deriveIncidentAnchors,
  hashTaskOutput,
  validateHostTaskScope,
} from './investigation-task-contract';
import { PLAYBOOK_REGISTRY } from './investigation-orchestrator';

const BOOT_ID = 'c31528b0-ab61-4f13-9b8d-bf7ee47b0b87';
const evidence = {
  observations: [{
    event: {
      event_type: 'NETWORK_CONNECT_ATTEMPT',
      host_identity: { boot_id: BOOT_ID },
      process_identity: { pid: 17601, exec_id: 'exec-lab-17601' },
      payload: { file_path: '/etc/shadow', network_endpoint: { destination_ip: '127.0.0.1', destination_port: 18080 } },
    },
  }],
};

describe('Runtime investigation task contract', () => {
  it('derives only incident-backed anchors', () => {
    expect(deriveIncidentAnchors(evidence)).toEqual({
      boot_ids: [BOOT_ID], pids: [17601], exec_ids: ['exec-lab-17601'],
      paths: ['/etc/shadow'], destinations: [{ ip: '127.0.0.1', port: 18080 }],
    });
  });

  it('accepts read-only scopes bound to observed process and boot evidence', () => {
    const anchors = deriveIncidentAnchors(evidence);
    expect(validateHostTaskScope('LINUX.PROCESS.IDENTITY', { pid: 17601, boot_id: BOOT_ID }, anchors)).toEqual({ pid: 17601, boot_id: BOOT_ID });
    expect(validateHostTaskScope('LINUX.FILE.METADATA', { path: '/etc/shadow', pid: 17601 }, anchors)).toEqual({ path: '/etc/shadow', pid: 17601 });
    expect(validateHostTaskScope('LINUX.NETWORK.CONNECTIONS', { pid: 17601, destination_ip: '127.0.0.1', destination_port: 18080 }, anchors)).toEqual({ pid: 17601, destination_ip: '127.0.0.1', destination_port: 18080 });
  });

  it('rejects arbitrary commands and scopes not present in incident evidence', () => {
    const anchors = deriveIncidentAnchors(evidence);
    expect(() => validateHostTaskScope('LINUX.PROCESS.IDENTITY', { pid: 17601, command: 'cat /etc/shadow' }, anchors)).toThrow('UNSUPPORTED_SCOPE_FIELD');
    expect(() => validateHostTaskScope('LINUX.PROCESS.IDENTITY', { pid: 99 }, anchors)).toThrow('PID_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
    expect(() => validateHostTaskScope('LINUX.FILE.METADATA', { path: '/root/.ssh/id_rsa' }, anchors)).toThrow('PATH_NOT_PRESENT_IN_INCIDENT_EVIDENCE');
    expect(() => validateHostTaskScope('CLOUD.EVIDENCE.CHAIN_RECOMPUTE', {}, anchors)).toThrow('HOST_PLAYBOOK_NOT_ALLOWED');
    expect(() => validateHostTaskScope('LINUX.EVIDENCE.VERIFY', { from_sequence: 10 }, anchors)).toThrow('UNSUPPORTED_SCOPE_FIELD');
  });

  it('keeps full-ledger verification scope and output within Runtime limits', () => {
    expect(PLAYBOOK_REGISTRY['LINUX.EVIDENCE.VERIFY'].allowed_scope_keys).toEqual([]);
    expect(PLAYBOOK_REGISTRY['LINUX.EVIDENCE.VERIFY'].max_output_bytes).toBe(16 * 1024);
  });

  it('creates deterministic, technically bounded Cloud interpretation for loopback socket state', () => {
    const output = { sockets: [{ remote: { ip: '127.0.0.1', port: 18080 }, state: 'SYN_SENT' }] };
    const resultHash = hashTaskOutput(output);
    const summary = analyzeRuntimeTaskResult('LINUX.NETWORK.CONNECTIONS', output, {
      resultHash, evidenceRecordHash: 'a'.repeat(64), completedAt: '2026-11-11T12:00:00.000Z',
    });
    expect(summary.conclusion).toContain('cannot establish data transfer');
    expect((summary.findings as Array<Record<string, unknown>>)[0].detail).toContain('0 peer(s) classify as publicly routable');
    expect((summary.provenance as Record<string, unknown>).evidence_status).toBe('AGENT_REPORTED_NOT_CLOUD_VERIFIED');
  });
});
