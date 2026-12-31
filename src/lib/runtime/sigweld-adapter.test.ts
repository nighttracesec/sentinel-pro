import { describe, it, expect } from 'vitest';
import { sigweldEventToRuntimeIncident, type SigweldAuditEvent } from './sigweld-adapter';

describe('sigweldEventToRuntimeIncident', () => {
  it('converts a Gatekeeper PQC downgrade/deny event into a confirmed R2 runtime incident', () => {
    const event: SigweldAuditEvent = {
      schema: 'sigweld-audit/v1',
      eventType: 'GATEKEEPER_DENY',
      source: 'sigweld-gatekeeper',
      endpoint: '/v1/k8s/admit',
      timestamp: '2026-12-02T14:00:00.000Z',
      reason: 'missing_valid_ml-dsa-65',
      lifecycle_status: 'UNKNOWN_TRUST',
      signer_trust: 'UNTRUSTED',
      cryptoProfile: 'hybrid-ed25519-mldsa65-v1',
      artifact: 'ghcr.io/acme/rogue-pod:latest',
      durationMs: 1.42,
    };

    const normalized = sigweldEventToRuntimeIncident(event);
    expect(normalized.ruleId).toBe('SIGWELD_GATEKEEPER_DENY');
    expect(normalized.severity).toBe('HIGH');
    expect(normalized.containmentLevel).toBe('R2');
    expect(normalized.containmentStatus).toBe('ACTION_CONFIRMED');
    expect(normalized.actorType).toBe('SERVICE');
    expect(normalized.actorId).toBe('ghcr.io/acme/rogue-pod:latest');
    expect(normalized.sanitizedEnvelope.contract_version).toBe('sentinel-runtime-incident-v1');
  });

  it('escalates revoked key Gatekeeper blocks to CRITICAL severity', () => {
    const event: SigweldAuditEvent = {
      schema: 'sigweld-audit/v1',
      eventType: 'GATEKEEPER_DENY',
      source: 'sigweld-gatekeeper',
      endpoint: '/v1/verify',
      timestamp: '2026-12-02T14:05:00.000Z',
      reason: 'revoked_by_vault',
      lifecycle_status: 'REVOKED_KEY',
      signer_trust: 'REVOKED',
      cryptoProfile: 'hybrid-ed25519-mldsa87-v1',
      artifact: 'ghcr.io/acme/api:1.5.0',
      durationMs: 0.85,
    };

    const normalized = sigweldEventToRuntimeIncident(event);
    expect(normalized.severity).toBe('CRITICAL');
    expect(normalized.containmentLevel).toBe('R2');
    expect(normalized.containmentStatus).toBe('ACTION_CONFIRMED');
  });
});
