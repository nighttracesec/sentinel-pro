import { createHash } from 'node:crypto';

export const MAX_RUNTIME_INCIDENT_BYTES = 128 * 1024;

const SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL']);
const ACTOR_TYPES = new Set(['AI_AGENT', 'HUMAN', 'SERVICE', 'WORKLOAD', 'UNKNOWN']);
const CONTAINMENT_LEVELS = new Set(['R0', 'R1', 'R2', 'R3', 'R4']);
const CONTAINMENT_STATUSES = new Set([
  'OBSERVED', 'ACTION_PLANNED', 'ACTION_DISPATCHED', 'ACTION_CONFIRMED', 'ACTION_FAILED', 'ACTION_OUTCOME_UNKNOWN',
]);
const SENSITIVE_FIELD = /(^|[_-])(authorization|token|password|passwd|secret|api[_-]?key|private[_-]?key|command[_-]?line|argv|arguments?|process[_-]?args|environment|env|stdin|stdout|stderr|output)([_-]|$)/i;

export interface NormalizedRuntimeIncident {
  clientIncidentId: string;
  idempotencyKey: string;
  payloadSha256: string;
  actorType: string;
  actorId: string;
  ruleId: string;
  severity: string;
  containmentLevel: string;
  containmentStatus: string;
  evidenceRecordHash: string;
  sanitizedEnvelope: Record<string, unknown>;
  redactedFieldCount: number;
}

export class RuntimeIncidentValidationError extends Error {
  constructor(message: string, readonly status = 400) {
    super(message);
    this.name = 'RuntimeIncidentValidationError';
  }
}

export function normalizeRuntimeIncident(body: unknown): NormalizedRuntimeIncident {
  if (!isRecord(body)) throw new RuntimeIncidentValidationError('INVALID_INCIDENT');
  const incidentId = boundedString(body.incident_id, 128);
  const idempotencyKey = boundedString(body.idempotency_key, 64);
  const evidenceRecordHash = boundedString(body.evidence_record_hash, 64);
  if (!incidentId || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(incidentId)) throw new RuntimeIncidentValidationError('INVALID_INCIDENT_ID');
  if (!idempotencyKey || !/^[a-f0-9]{64}$/i.test(idempotencyKey)) throw new RuntimeIncidentValidationError('INVALID_IDEMPOTENCY_KEY');
  if (!evidenceRecordHash || !/^[a-f0-9]{64}$/i.test(evidenceRecordHash)) throw new RuntimeIncidentValidationError('INVALID_EVIDENCE_HASH');

  const actorType = boundedString(body.actor_type, 32);
  const actorId = boundedString(body.actor_id, 256);
  const ruleId = boundedString(body.rule_id, 128);
  const severity = boundedString(body.severity, 24);
  const containmentLevel = boundedString(body.containment_level, 2);
  const containmentStatus = boundedString(body.containment_status, 32);
  if (!actorType || !ACTOR_TYPES.has(actorType)) throw new RuntimeIncidentValidationError('INVALID_ACTOR_TYPE');
  if (!actorId || !ruleId || !severity || !SEVERITIES.has(severity) || !containmentLevel || !CONTAINMENT_LEVELS.has(containmentLevel) || !containmentStatus || !CONTAINMENT_STATUSES.has(containmentStatus)) {
    throw new RuntimeIncidentValidationError('INVALID_INCIDENT_FIELDS');
  }
  if (!isRecord(body.sanitized_envelope)) throw new RuntimeIncidentValidationError('INVALID_ENVELOPE');
  if (body.sanitized_envelope.contract_version !== 'sentinel-runtime-incident-v1') {
    throw new RuntimeIncidentValidationError('UNSUPPORTED_ENVELOPE_VERSION');
  }

  const redaction = { count: 0, nodes: 0 };
  const sanitizedEnvelope = sanitizeTree(body.sanitized_envelope, redaction, 0);
  if (!isRecord(sanitizedEnvelope)) throw new RuntimeIncidentValidationError('INVALID_ENVELOPE');
  if (redaction.nodes > 10000) throw new RuntimeIncidentValidationError('ENVELOPE_COMPLEXITY_LIMIT', 413);

  const stablePayload = {
    incident_id: incidentId,
    idempotency_key: idempotencyKey.toLowerCase(),
    evidence_record_hash: evidenceRecordHash.toLowerCase(),
    actor_type: actorType,
    actor_id: actorId,
    rule_id: ruleId,
    severity,
    containment_level: containmentLevel,
    containment_status: containmentStatus,
    sanitized_envelope: sanitizedEnvelope,
  };
  const payloadSha256 = createHash('sha256').update(canonicalJson(stablePayload)).digest('hex');
  return {
    clientIncidentId: incidentId,
    idempotencyKey: idempotencyKey.toLowerCase(),
    payloadSha256,
    actorType,
    actorId,
    ruleId,
    severity,
    containmentLevel,
    containmentStatus,
    evidenceRecordHash: evidenceRecordHash.toLowerCase(),
    sanitizedEnvelope,
    redactedFieldCount: redaction.count,
  };
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`;
}

function sanitizeTree(value: unknown, state: { count: number; nodes: number }, depth: number): unknown {
  state.nodes++;
  if (depth > 12 || state.nodes > 10000) throw new RuntimeIncidentValidationError('ENVELOPE_COMPLEXITY_LIMIT', 413);
  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new RuntimeIncidentValidationError('INVALID_ENVELOPE_VALUE');
    return value;
  }
  if (typeof value === 'string') {
    if (Buffer.byteLength(value, 'utf8') > 8192) throw new RuntimeIncidentValidationError('ENVELOPE_STRING_LIMIT', 413);
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length > 512) throw new RuntimeIncidentValidationError('ENVELOPE_ARRAY_LIMIT', 413);
    return value.map(item => sanitizeTree(item, state, depth + 1));
  }
  if (!isRecord(value)) throw new RuntimeIncidentValidationError('INVALID_ENVELOPE_VALUE');
  const keys = Object.keys(value);
  if (keys.length > 256) throw new RuntimeIncidentValidationError('ENVELOPE_OBJECT_LIMIT', 413);
  const output: Record<string, unknown> = {};
  for (const key of keys) {
    if (key.length > 128) throw new RuntimeIncidentValidationError('ENVELOPE_KEY_LIMIT', 413);
    if (key === '__proto__' || key === 'prototype' || key === 'constructor' || /[\u0000-\u001f]/.test(key)) {
      throw new RuntimeIncidentValidationError('INVALID_ENVELOPE_KEY');
    }
    if (key === 'arguments_capture_status') {
      const status = value[key];
      if (typeof status === 'string' && /^[A-Z_]{1,48}$/.test(status)) output[key] = status;
      else state.count++;
      continue;
    }
    if ((key === 'executable_path' || key === 'binary_path') && typeof value[key] === 'string') {
      output[key] = (value[key] as string)
        .replace(/(\/home\/)[^/\s]+/g, '$1<user>')
        .replace(/(\/mnt\/c\/Users\/)[^/\s]+/gi, '$1<user>')
        .slice(0, 512);
      continue;
    }
    if (SENSITIVE_FIELD.test(key)) { state.count++; continue; }
    if (key === 'command_display') {
      if (typeof value[key] !== 'string') { state.count++; continue; }
      output[key] = sanitizeCommandDisplay(value[key] as string, state);
      continue;
    }
    output[key] = sanitizeTree(value[key], state, depth + 1);
  }
  return output;
}

function sanitizeCommandDisplay(value: string, state: { count: number; nodes: number }): string {
  let command = value.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 2048);
  const replacements: Array<[RegExp, string]> = [
    [/((?:^|\s)--?(?:token|access[-_]?token|api[-_]?key|password|passwd|secret|client[-_]?secret|access[-_]?key|private[-_]?key|authorization|credential|user|username)(?:=|\s+))(?:(?:"[^"]*")|(?:'[^']*')|[^\s]+)/gi, '$1[REDACTED]'],
    [/((?:^|\s)(?:-u|--user)(?:=|\s+))(?:(?:"[^"]*")|(?:'[^']*')|[^\s]+)/gi, '$1[REDACTED]'],
    [/((?:^|\s)[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CLIENT_SECRET)[A-Z0-9_]*=)(?:(?:"[^"]*")|(?:'[^']*')|[^\s]+)/gi, '$1[REDACTED]'],
    [/(?:authorization\s*[:=]\s*)?bearer\s+[A-Za-z0-9._~+/-]{8,}/gi, 'Bearer [REDACTED]'],
    [/(https?:\/\/)[^/\s:@]+:[^@\s/]+(@)/gi, '$1[REDACTED]$2'],
    [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]'],
    [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, '[REDACTED_AWS_KEY]'],
    [/\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})\b/g, '[REDACTED_TOKEN]'],
    [/((?:["']?(?:token|password|passwd|secret|api[_-]?key|private[_-]?key)["']?\s*[:=]\s*["']?))([^"'&,\s}]+)/gi, '$1[REDACTED]'],
  ];
  for (const [pattern, replacement] of replacements) {
    command = command.replace(pattern, (...args: unknown[]) => {
      state.count++;
      return String(args[0]).replace(pattern, replacement);
    });
  }
  command = command.replace(/(\/home\/)[^/\s]+/g, '$1<user>').replace(/(\/mnt\/c\/Users\/)[^/\s]+/gi, '$1<user>');
  return command;
}

function boundedString(value: unknown, maxLength: number): string | null {
  return typeof value === 'string' && value.length > 0 && value.length <= maxLength ? value : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
