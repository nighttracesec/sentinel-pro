import { NextRequest, NextResponse } from 'next/server';
import { verifyRuntimeToken } from '@/lib/auth/runtime-tokens';
import { getSupabaseAdmin } from '@/lib/admin';
import { MAX_RUNTIME_INCIDENT_BYTES, normalizeRuntimeIncident, RuntimeIncidentValidationError } from '@/lib/runtime/incident-ingest';
import { reserveApiQuota } from '@/lib/usage-meter';
import { getCapabilities, type PlanId } from '@/utils/planFeatures';
import { RUNTIME_ANALYZER_VERSION } from '@/lib/runtime/analyze-incident';
import { buildRuntimeAnalysisReport, hashRuntimeAnalysisReport, runtimeAnalysisStatus, updateCloudAnalysisMetadata } from '@/lib/runtime/analysis-service';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  const authHeader = req.headers.get('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!token) return NextResponse.json({ ok: false, error: 'MISSING_BEARER_TOKEN' }, { status: 401 });

  const host = await verifyRuntimeToken(token);
  if (!host) return NextResponse.json({ ok: false, error: 'INVALID_OR_REVOKED_RUNTIME_TOKEN' }, { status: 401 });

  const declaredLength = Number(req.headers.get('content-length'));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RUNTIME_INCIDENT_BYTES) {
    return NextResponse.json({ ok: false, error: 'INCIDENT_TOO_LARGE' }, { status: 413 });
  }

  if (!(req.headers.get('content-type') || '').toLowerCase().includes('application/json')) {
    return NextResponse.json({ ok: false, error: 'JSON_CONTENT_TYPE_REQUIRED' }, { status: 415 });
  }

  let body: unknown;
  try {
    body = await readBoundedJson(req);
  } catch (error) {
    if (error instanceof Error && error.message === 'INCIDENT_TOO_LARGE') {
      return NextResponse.json({ ok: false, error: 'INCIDENT_TOO_LARGE' }, { status: 413 });
    }
    return NextResponse.json({ ok: false, error: 'MALFORMED_OR_OVERSIZED_JSON' }, { status: 400 });
  }

  let incident;
  try {
    if (Buffer.byteLength(JSON.stringify(body), 'utf8') > MAX_RUNTIME_INCIDENT_BYTES) {
      return NextResponse.json({ ok: false, error: 'INCIDENT_TOO_LARGE' }, { status: 413 });
    }
    incident = normalizeRuntimeIncident(body);
  } catch (error) {
    if (error instanceof RuntimeIncidentValidationError) {
      return NextResponse.json({ ok: false, error: error.message }, { status: error.status });
    }
    return NextResponse.json({ ok: false, error: 'INVALID_INCIDENT' }, { status: 400 });
  }

  const receivedAt = new Date().toISOString();
  const cloudMetadata = {
    received_at: receivedAt,
    host_environment: host.environment,
    transport_authentication: 'RUNTIME_HOST_TOKEN',
    agent_integrity: 'NOT_INDEPENDENTLY_VERIFIED',
    evidence_chain: 'AGENT_REPORTED_NOT_CLOUD_VERIFIED',
    analysis_status: 'PENDING',
    redacted_field_count: incident.redactedFieldCount,
    payload_sha256: incident.payloadSha256,
  };
  const sanitizedEnvelope = { ...incident.sanitizedEnvelope, cloud_ingest: cloudMetadata };
  const supabase = getSupabaseAdmin();
  const { data: row, error } = await supabase
    .from('runtime_incidents')
    .insert({
      organization_id: host.organization_id,
      host_id: host.id,
      client_incident_id: incident.clientIncidentId,
      idempotency_key: incident.idempotencyKey,
      payload_sha256: incident.payloadSha256,
      actor_type: incident.actorType,
      actor_id: incident.actorId,
      rule_id: incident.ruleId,
      severity: incident.severity,
      containment_level: incident.containmentLevel,
      containment_status: incident.containmentStatus,
      evidence_record_hash: incident.evidenceRecordHash,
      sanitized_envelope: sanitizedEnvelope,
    })
    .select('id, client_incident_id, idempotency_key, payload_sha256, created_at')
    .single();

  if (error?.code === '23505') {
    const { data: existing, error: lookupError } = await supabase
      .from('runtime_incidents')
      .select('id, client_incident_id, idempotency_key, payload_sha256, created_at, analysis_result, sanitized_envelope')
      .eq('host_id', host.id)
      .eq('idempotency_key', incident.idempotencyKey)
      .maybeSingle();
    if (lookupError || !existing) return NextResponse.json({ ok: false, error: 'IDEMPOTENCY_LOOKUP_FAILED' }, { status: 500 });
    if (existing.payload_sha256 !== incident.payloadSha256 || existing.client_incident_id !== incident.clientIncidentId) {
      return NextResponse.json({ ok: false, error: 'IDEMPOTENCY_KEY_REUSED_WITH_DIFFERENT_PAYLOAD' }, { status: 409 });
    }
    const existingBilling = existing.analysis_result && typeof existing.analysis_result === 'object'
      ? (existing.analysis_result as Record<string, unknown>).billing as Record<string, unknown> | undefined : undefined;
    const existingPulses = Number.isSafeInteger(existingBilling?.units) ? Number(existingBilling?.units) : 0;
    return incidentReceipt(existing, true, runtimeAnalysisStatus(existing), existingPulses);
  }

  if (error || !row) {
    return NextResponse.json({ ok: false, error: 'INCIDENT_STORE_FAILED' }, { status: 500 });
  }

  // A database trigger updates the host counter in the same transaction as
  // this insert, so the incident row and its count cannot diverge on retries.
  const analysisStatus = await analyzeNewRuntimeIncident(supabase, host.organization_id, row, incident, sanitizedEnvelope);
  return NextResponse.json({
    ok: true,
    duplicate: false,
    incident_id: row.id,
    client_incident_id: row.client_incident_id,
    idempotency_key: incident.idempotencyKey,
    recorded_at: row.created_at,
    analysis_status: analysisStatus,
    analysis_pulses: analysisStatus === 'COMPLETED' ? 1 : 0,
  });
}

function incidentReceipt(row: { id: string; client_incident_id: string; idempotency_key: string; created_at: string }, duplicate: boolean, analysisStatus: string, analysisPulses = 0) {
  return NextResponse.json({
    ok: true,
    duplicate,
    incident_id: row.id,
    client_incident_id: row.client_incident_id,
    idempotency_key: row.idempotency_key,
    recorded_at: row.created_at,
    analysis_status: analysisStatus,
    analysis_pulses: analysisPulses,
  });
}

async function updateAnalysisStatus(
  supabase: ReturnType<typeof getSupabaseAdmin>,
  incidentId: string,
  envelope: Record<string, unknown>,
  status: string,
  details: Record<string, unknown> = {},
) {
  const updatedEnvelope = updateCloudAnalysisMetadata(envelope, status, details);
  const { error } = await supabase.from('runtime_incidents')
    .update({ sanitized_envelope: updatedEnvelope })
    .eq('id', incidentId);
  if (error) console.error('[runtime-analysis] failed to persist analysis status', status);
  return updatedEnvelope;
}

type StoredRuntimeIncident = {
  id: string;
  client_incident_id: string;
  idempotency_key: string;
  created_at: string;
};

async function analyzeNewRuntimeIncident(
  supabase: ReturnType<typeof getSupabaseAdmin>,
  organizationId: string,
  row: StoredRuntimeIncident,
  incident: ReturnType<typeof normalizeRuntimeIncident>,
  envelope: Record<string, unknown>,
): Promise<string> {
  const { data: profile, error: profileError } = await supabase
    .from('profiles')
    .select('tier')
    .eq('id', organizationId)
    .maybeSingle();
  if (profileError) {
    await updateAnalysisStatus(supabase, row.id, envelope, 'ANALYSIS_UNAVAILABLE', { analysis_error_code: 'PLAN_LOOKUP_FAILED' });
    return 'ANALYSIS_UNAVAILABLE';
  }

  const tier = typeof profile?.tier === 'string' ? profile.tier.trim().toUpperCase().replace(/\s+/g, '_') : null;
  const capabilities = getCapabilities(tier);
  if (!capabilities.runtimeFleetEnabled || !capabilities.runtimeIncidentIntel) {
    await updateAnalysisStatus(supabase, row.id, envelope, 'NOT_INCLUDED', { analysis_error_code: 'RUNTIME_ANALYSIS_NOT_INCLUDED' });
    return 'NOT_INCLUDED';
  }

  let reservation: Awaited<ReturnType<typeof reserveApiQuota>>;
  try {
    reservation = await reserveApiQuota(organizationId, (tier || null) as PlanId | null);
  } catch {
    await updateAnalysisStatus(supabase, row.id, envelope, 'ANALYSIS_UNAVAILABLE', { analysis_error_code: 'QUOTA_SERVICE_UNAVAILABLE' });
    return 'ANALYSIS_UNAVAILABLE';
  }
  if (!reservation.allowed) {
    await updateAnalysisStatus(supabase, row.id, envelope, 'QUOTA_REQUIRED', {
      analysis_required_pulses: 1,
      analysis_quota_used: reservation.used,
      analysis_quota_limit: reservation.limit,
    });
    return 'QUOTA_REQUIRED';
  }

  try {
    const analysisIncident = {
      ...row,
      rule_id: incident.ruleId,
      severity: incident.severity,
      containment_level: incident.containmentLevel,
      containment_status: incident.containmentStatus,
      evidence_record_hash: incident.evidenceRecordHash,
      sanitized_envelope: updateCloudAnalysisMetadata(envelope, 'PENDING'),
    };
    const report = buildRuntimeAnalysisReport(analysisIncident, { units: 1, trigger: 'AUTO_ON_INGEST' });
    const analysisPayloadSha256 = hashRuntimeAnalysisReport(report);
    const completedAt = new Date().toISOString();
    const completedEnvelope = updateCloudAnalysisMetadata(envelope, 'COMPLETED', {
      analysis_completed_at: completedAt,
      analysis_version: RUNTIME_ANALYZER_VERSION,
      analysis_trigger: 'AUTO_ON_INGEST',
      analysis_pulses: 1,
    });
    const { data: updated, error: updateError } = await supabase
      .from('runtime_incidents')
      .update({
        analysis_result: report,
        analysis_version: report.analyzer_version,
        analysis_completed_at: completedAt,
        analysis_payload_sha256: analysisPayloadSha256,
        sanitized_envelope: completedEnvelope,
      })
      .eq('id', row.id)
      .is('analysis_result', null)
      .select('id')
      .maybeSingle();
    if (updateError) throw new Error('ANALYSIS_STORE_FAILED');
    if (!updated) {
      await reservation.release();
      const { data: existing } = await supabase.from('runtime_incidents')
        .select('analysis_result, sanitized_envelope')
        .eq('id', row.id)
        .maybeSingle();
      return existing ? runtimeAnalysisStatus(existing) : 'PENDING';
    }
    await reservation.commit();
    return 'COMPLETED';
  } catch {
    await reservation.release();
    await updateAnalysisStatus(supabase, row.id, envelope, 'ANALYSIS_FAILED', { analysis_error_code: 'ANALYSIS_STORE_OR_ENGINE_FAILED' });
    return 'ANALYSIS_FAILED';
  }
}

async function readBoundedJson(req: NextRequest): Promise<unknown> {
  if (!req.body) throw new Error('MISSING_BODY');
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_RUNTIME_INCIDENT_BYTES) {
        await reader.cancel();
        throw new Error('INCIDENT_TOO_LARGE');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  return JSON.parse(decoded) as unknown;
}
