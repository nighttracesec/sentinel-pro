import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { getSupabaseAdmin, isAdmin } from '@/lib/admin';
import { getCapabilities, type PlanId } from '@/utils/planFeatures';
import { reserveApiQuota } from '@/lib/usage-meter';
import { RUNTIME_ANALYZER_VERSION } from '@/lib/runtime/analyze-incident';
import { buildRuntimeAnalysisReport, hashRuntimeAnalysisReport, updateCloudAnalysisMetadata } from '@/lib/runtime/analysis-service';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(_req: NextRequest, { params }: { params: Promise<{ incidentId: string }> }) {
  const { incidentId } = await params;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(incidentId)) {
    return NextResponse.json({ ok: false, error: 'INVALID_INCIDENT_ID' }, { status: 400 });
  }

  const session = await createSupabaseServer();
  const { data: { user } } = await session.auth.getUser();
  if (!user) return NextResponse.json({ ok: false, error: 'UNAUTHORIZED' }, { status: 401 });
  const admin = isAdmin(user.email, user.id, user.email_confirmed_at);

  const { data: profile } = await session.from('profiles').select('tier').eq('id', user.id).maybeSingle();
  const tier = typeof profile?.tier === 'string' ? profile.tier.trim().toUpperCase().replace(/\s+/g, '_') : null;
  const supabase = getSupabaseAdmin();
  let incidentQuery = supabase.from('runtime_incidents').select('*').eq('id', incidentId);
  if (!admin) incidentQuery = incidentQuery.eq('organization_id', user.id);
  const { data: incident, error: incidentError } = await incidentQuery.maybeSingle();
  if (incidentError) return NextResponse.json({ ok: false, error: 'INCIDENT_LOOKUP_FAILED' }, { status: 500 });
  if (!incident) return NextResponse.json({ ok: false, error: 'INCIDENT_NOT_FOUND' }, { status: 404 });
  const savedAnalysis = incident.analysis_result && typeof incident.analysis_result === 'object' ? incident.analysis_result as Record<string, unknown> : null;
  const refreshExisting = Boolean(savedAnalysis && savedAnalysis.analyzer_version !== RUNTIME_ANALYZER_VERSION);
  if (savedAnalysis && !refreshExisting) {
    return NextResponse.json({ ok: true, cached: true, analysis_result: incident.analysis_result, billable_pulses: 0 });
  }

  const capabilities = getCapabilities(tier);
  if (!admin && !refreshExisting && (!capabilities.runtimeFleetEnabled || !capabilities.runtimeIncidentIntel)) {
    return NextResponse.json({ ok: false, error: 'RUNTIME_ANALYSIS_NOT_INCLUDED', analysis_available: false }, { status: 403 });
  }

  let reservation: Awaited<ReturnType<typeof reserveApiQuota>> | null = null;
  if (!admin && !refreshExisting) {
    try {
      reservation = await reserveApiQuota(user.id, (tier || null) as PlanId | null);
    } catch {
      return NextResponse.json({ ok: false, error: 'ANALYSIS_QUOTA_UNAVAILABLE' }, { status: 503 });
    }
    if (!reservation.allowed) {
      return NextResponse.json({ ok: false, error: 'API_PULSE_LIMIT_REACHED', used: reservation.used, limit: reservation.limit }, { status: 429 });
    }
  }

  try {
    const report = buildRuntimeAnalysisReport(incident, {
      units: admin || refreshExisting ? 0 : 1,
      trigger: refreshExisting ? 'FREE_VERSION_REFRESH' : 'MANUAL_REQUEST',
    });
    const analysisPayloadSha256 = hashRuntimeAnalysisReport(report);
    const completedAt = new Date().toISOString();
    const completedEnvelope = updateCloudAnalysisMetadata(incident.sanitized_envelope, 'COMPLETED', {
      analysis_completed_at: completedAt,
      analysis_version: report.analyzer_version,
      analysis_trigger: refreshExisting ? 'FREE_VERSION_REFRESH' : 'MANUAL_REQUEST',
      analysis_pulses: admin || refreshExisting ? 0 : 1,
    });
    let updateQuery = supabase
      .from('runtime_incidents')
      .update({
        analysis_result: report,
        analysis_version: report.analyzer_version,
        analysis_completed_at: completedAt,
        analysis_payload_sha256: analysisPayloadSha256,
        sanitized_envelope: completedEnvelope,
      })
      .eq('id', incidentId);
    if (refreshExisting) {
      if (typeof incident.analysis_version === 'string') updateQuery = updateQuery.eq('analysis_version', incident.analysis_version);
      else updateQuery = updateQuery.is('analysis_version', null);
    } else {
      updateQuery = updateQuery.is('analysis_result', null);
    }
    const { data: updated, error: updateError } = await updateQuery
      .select('id')
      .maybeSingle();

    if (updateError) {
      await reservation?.release();
      return NextResponse.json({ ok: false, error: 'ANALYSIS_STORE_FAILED' }, { status: 500 });
    }
    if (!updated) {
      let existingQuery = supabase.from('runtime_incidents').select('analysis_result').eq('id', incidentId);
      if (!admin) existingQuery = existingQuery.eq('organization_id', user.id);
      const { data: existing } = await existingQuery.maybeSingle();
      await reservation?.release();
      if (!existing?.analysis_result) return NextResponse.json({ ok: false, error: 'ANALYSIS_STORE_CONFLICT' }, { status: 409 });
      return NextResponse.json({ ok: true, cached: true, analysis_result: existing.analysis_result, billable_pulses: 0 });
    }

    await reservation?.commit();
    return NextResponse.json({ ok: true, cached: false, refreshed: refreshExisting, analysis_result: report, billable_pulses: admin || refreshExisting ? 0 : 1 });
  } catch {
    await reservation?.release();
    return NextResponse.json({ ok: false, error: 'ANALYSIS_FAILED' }, { status: 500 });
  }
}
