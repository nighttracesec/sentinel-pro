import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { canonicalJson } from './incident-ingest';
import { analyzeRuntimeIncident, type RuntimeIncidentForAnalysis } from './analyze-incident';

export type RuntimeAnalysisTrigger = 'AUTO_ON_INGEST' | 'MANUAL_REQUEST' | 'FREE_VERSION_REFRESH';

type JsonRecord = Record<string, unknown>;

function asRecord(value: unknown): JsonRecord {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as JsonRecord : {};
}

export function buildRuntimeAnalysisReport(
  incident: RuntimeIncidentForAnalysis,
  options: { units: number; trigger: RuntimeAnalysisTrigger },
) {
  const started = performance.now();
  const analysis = analyzeRuntimeIncident(incident);
  const durationMs = Math.max(0, Math.round(performance.now() - started));
  return {
    ...analysis,
    billing: {
      unit: 'API_PULSE',
      units: options.units,
      trigger: options.trigger,
    },
    processing: {
      mode: 'DETERMINISTIC_CLOUD_REVIEW',
      analysis_duration_ms: durationMs,
      host_commands_executed: false,
      external_intelligence_queried: false,
    },
  };
}

export function hashRuntimeAnalysisReport(report: unknown): string {
  return createHash('sha256').update(canonicalJson(report)).digest('hex');
}

export function updateCloudAnalysisMetadata(
  envelopeValue: unknown,
  status: string,
  details: JsonRecord = {},
): JsonRecord {
  const envelope = asRecord(envelopeValue);
  const cloudIngest = asRecord(envelope.cloud_ingest);
  return {
    ...envelope,
    cloud_ingest: {
      ...cloudIngest,
      analysis_status: status,
      ...details,
    },
  };
}

export function runtimeAnalysisStatus(incident: {
  analysis_result?: unknown;
  sanitized_envelope?: unknown;
}): string {
  if (incident.analysis_result && typeof incident.analysis_result === 'object') return 'COMPLETED';
  const envelope = asRecord(incident.sanitized_envelope);
  const cloudIngest = asRecord(envelope.cloud_ingest);
  return typeof cloudIngest.analysis_status === 'string' ? cloudIngest.analysis_status : 'NOT_REQUESTED';
}
