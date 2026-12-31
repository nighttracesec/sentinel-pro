import { createHash, randomUUID } from 'node:crypto';
import {
  normalizeRuntimeIncident,
  type NormalizedRuntimeIncident,
} from './incident-ingest';

export interface SigweldAuditEvent {
  schema: 'sigweld-audit/v1';
  eventType: 'GATEKEEPER_DENY' | 'VAULT_REVOKE' | 'VAULT_ROTATE';
  source: string;
  endpoint?: string;
  timestamp: string;
  reason: string;
  lifecycle_status?: string | null;
  signer_trust?: string | null;
  cryptoProfile?: string | null;
  artifact?: string | null;
  durationMs?: number;
}

function sha256Hex(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

function mapSeverity(event: SigweldAuditEvent): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL' {
  if (event.signer_trust === 'REVOKED' || event.eventType === 'VAULT_REVOKE') return 'CRITICAL';
  if (event.eventType === 'GATEKEEPER_DENY') return 'HIGH';
  return 'INFORMATIONAL';
}

/**
 * Converts a Sigweld Gatekeeper or Vault audit event (`sigweld-audit/v1`) into a
 * normalized `sentinel-runtime-incident-v1` incident for Sentinel Runtime ingestion.
 */
export function sigweldEventToRuntimeIncident(event: SigweldAuditEvent): NormalizedRuntimeIncident {
  const incidentId = `sigweld-${event.eventType.toLowerCase()}-${randomUUID().slice(0, 8)}`;
  const envelope = {
    contract_version: 'sentinel-runtime-incident-v1',
    provider: 'sigweld',
    event_type: event.eventType,
    endpoint: event.endpoint ?? null,
    reason: event.reason,
    lifecycle_status: event.lifecycle_status ?? null,
    signer_trust: event.signer_trust ?? null,
    crypto_profile: event.cryptoProfile ?? null,
    artifact: event.artifact ?? null,
    duration_ms: event.durationMs ?? null,
    observed_at: event.timestamp,
  };

  const evidenceRecordHash = sha256Hex(envelope);
  const idempotencyKey = sha256Hex({
    source: event.source,
    eventType: event.eventType,
    timestamp: event.timestamp,
    reason: event.reason,
    artifact: event.artifact ?? null,
  });

  const isBlocked = event.eventType === 'GATEKEEPER_DENY';

  return normalizeRuntimeIncident({
    incident_id: incidentId,
    idempotency_key: idempotencyKey,
    evidence_record_hash: evidenceRecordHash,
    actor_type: 'SERVICE',
    actor_id: event.artifact || event.source,
    rule_id: `SIGWELD_${event.eventType}`,
    severity: mapSeverity(event),
    containment_level: isBlocked ? 'R2' : 'R0',
    containment_status: isBlocked ? 'ACTION_CONFIRMED' : 'OBSERVED',
    sanitized_envelope: envelope,
  });
}
