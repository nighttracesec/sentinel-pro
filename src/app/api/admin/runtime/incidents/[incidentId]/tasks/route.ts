import { randomBytes } from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { getSupabaseAdmin, isAdmin } from '@/lib/admin';
import { PLAYBOOK_REGISTRY, type InvestigationPlaybookId } from '@/lib/runtime/investigation-orchestrator';
import { deriveIncidentAnchors, HOST_INVESTIGATION_PLAYBOOKS, validateHostTaskScope } from '@/lib/runtime/investigation-task-contract';
import { classifySyntheticFixture } from '@/lib/runtime/synthetic-fixture';
import { getCapabilities, type PlanId } from '@/utils/planFeatures';
import { reserveApiQuota } from '@/lib/usage-meter';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function authorizeIncident(incidentId: string) {
  if (!UUID_PATTERN.test(incidentId)) return { response: NextResponse.json({ ok: false, error: 'INVALID_INCIDENT_ID' }, { status: 400 }) };
  const session = await createSupabaseServer();
  const { data: { user } } = await session.auth.getUser();
  if (!user) return { response: NextResponse.json({ ok: false, error: 'UNAUTHORIZED' }, { status: 401 }) };
  const supabase = getSupabaseAdmin();
  let query = supabase.from('runtime_incidents')
    .select('id,organization_id,host_id,sanitized_envelope')
    .eq('id', incidentId);
  if (!isAdmin(user.email, user.id, user.email_confirmed_at)) query = query.eq('organization_id', user.id);
  const { data: incident, error } = await query.maybeSingle();
  if (error) return { response: NextResponse.json({ ok: false, error: 'INCIDENT_LOOKUP_FAILED' }, { status: 500 }) };
  if (!incident) return { response: NextResponse.json({ ok: false, error: 'INCIDENT_NOT_FOUND' }, { status: 404 }) };
  return { incident, user, supabase, session };
}

export async function GET(_req: NextRequest, { params }: { params: Promise<{ incidentId: string }> }) {
  const { incidentId } = await params;
  const authorized = await authorizeIncident(incidentId);
  if ('response' in authorized) return authorized.response;
  const { incident, supabase } = authorized;
  const [{ data: tasks, error: taskError }, { data: host, error: hostError }] = await Promise.all([
    supabase.from('runtime_investigation_tasks').select('*').eq('incident_id', incidentId).order('created_at', { ascending: false }).limit(50),
    supabase.from('runtime_hosts').select('capabilities,last_heartbeat_at').eq('id', incident.host_id).maybeSingle(),
  ]);
  if (taskError || hostError) {
    return NextResponse.json({ ok: false, error: 'TASK_QUEUE_UNAVAILABLE', message: 'Apply the Runtime investigation task migration before enabling the task panel.' }, { status: 503 });
  }
  const capabilities = host?.capabilities && typeof host.capabilities === 'object' ? host.capabilities as Record<string, unknown> : {};
  const heartbeatMs = host?.last_heartbeat_at ? Date.parse(host.last_heartbeat_at) : 0;
  const hostReady = capabilities.investigation_tasks === true && Date.now() - heartbeatMs <= 120_000;
  return NextResponse.json({
    ok: true,
    incident_id: incidentId,
    tasks: (tasks || []).map((task: Record<string, unknown>) => ({
      task_id: task.task_id,
      incident_id: task.incident_id,
      host_id: task.host_id,
      playbook_id: task.playbook_id,
      playbook_version: task.playbook_version,
      governance_level: task.governance_level,
      scope: task.scope,
      nonce: task.nonce,
      status: task.status,
      created_at: task.created_at,
      dispatched_at: task.dispatched_at,
      completed_at: task.completed_at,
      result_received_at: task.result_received_at,
      expires_at: task.expires_at,
      execution_duration_ms: task.execution_duration_ms,
      output_data: task.output_data,
      analysis_summary: task.analysis_summary,
      error_reason: task.error_reason,
      error_code: task.error_code,
      result_hash: task.result_hash,
      evidence_record_hash: task.evidence_record_hash,
      evidence_sequence: task.evidence_sequence,
    })),
    playbook_catalog: Object.values(PLAYBOOK_REGISTRY),
    execution_available: hostReady,
    task_execution: {
      available: hostReady,
      state: hostReady ? 'L0_READ_ONLY_READY' : 'HOST_TASK_EXECUTOR_NOT_RECENTLY_CONFIRMED',
      supported_playbooks: Array.isArray(capabilities.playbooks) ? capabilities.playbooks : [],
      last_heartbeat_at: host?.last_heartbeat_at || null,
      reason: hostReady ? null : 'Enable --investigation-tasks on Runtime and wait for its authenticated capability poll.',
      authorization_level: 'L0_PASSIVE_READ',
      destructive_actions_enabled: false,
    },
  });
}

export async function POST(req: NextRequest, { params }: { params: Promise<{ incidentId: string }> }) {
  const { incidentId } = await params;
  const authorized = await authorizeIncident(incidentId);
  if ('response' in authorized) return authorized.response;
  const { incident, user, supabase, session } = authorized;
  const contentLength = Number(req.headers.get('content-length') || '0');
  if (contentLength > 8192) return NextResponse.json({ ok: false, error: 'TASK_REQUEST_TOO_LARGE' }, { status: 413 });
  let body: Record<string, unknown>;
  try {
    const parsed = await req.json();
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('invalid');
    body = parsed as Record<string, unknown>;
  } catch {
    return NextResponse.json({ ok: false, error: 'INVALID_JSON' }, { status: 400 });
  }

  const playbookId = typeof body.playbook_id === 'string' ? body.playbook_id : '';
  if (!HOST_INVESTIGATION_PLAYBOOKS.includes(playbookId as InvestigationPlaybookId)) {
    return NextResponse.json({ ok: false, error: 'HOST_PLAYBOOK_NOT_ALLOWED', message: 'Only registered L0 read-only Runtime playbooks can be dispatched.' }, { status: 400 });
  }
  const playbook = PLAYBOOK_REGISTRY[playbookId as InvestigationPlaybookId];
  const envelope = incident.sanitized_envelope;
  const anchors = deriveIncidentAnchors(envelope);
  const synthetic = classifySyntheticFixture(envelope, undefined);
  if (synthetic.isSynthetic) return NextResponse.json({ ok: false, error: 'SYNTHETIC_HOST_DISPATCH_BLOCKED', reason: synthetic.reason }, { status: 409 });

  const { data: host, error: hostError } = await supabase.from('runtime_hosts')
    .select('id,environment,capabilities,last_heartbeat_at')
    .eq('id', incident.host_id).maybeSingle();
  if (hostError || !host) return NextResponse.json({ ok: false, error: 'RUNTIME_HOST_UNAVAILABLE' }, { status: 503 });
  const capabilities = host.capabilities && typeof host.capabilities === 'object' ? host.capabilities as Record<string, unknown> : {};
  const lastHeartbeat = host.last_heartbeat_at ? Date.parse(host.last_heartbeat_at) : 0;
  const supported = Array.isArray(capabilities.playbooks) ? capabilities.playbooks : [];
  if (capabilities.investigation_tasks !== true || Date.now() - lastHeartbeat > 120_000 || !supported.includes(playbookId)) {
    return NextResponse.json({ ok: false, error: 'RUNTIME_TASK_EXECUTOR_UNAVAILABLE', message: 'The enrolled Runtime host has not recently advertised this read-only playbook.' }, { status: 409 });
  }
  const { count: activeTaskCount, error: countError } = await supabase.from('runtime_investigation_tasks')
    .select('id', { count: 'exact', head: true })
    .eq('host_id', host.id)
    .in('status', ['PENDING', 'DISPATCHED']);
  if (countError) return NextResponse.json({ ok: false, error: 'TASK_QUEUE_UNAVAILABLE' }, { status: 503 });
  if ((activeTaskCount || 0) >= 10) return NextResponse.json({ ok: false, error: 'HOST_TASK_QUEUE_LIMIT', message: 'This host already has ten pending or leased read-only tasks.' }, { status: 429 });
  let scope: Record<string, unknown>;
  try {
    scope = validateHostTaskScope(playbookId, body.scope ?? {}, anchors);
  } catch (error) {
    return NextResponse.json({ ok: false, error: error instanceof Error ? error.message : 'INVALID_TASK_SCOPE' }, { status: 400 });
  }
  if (['LINUX.PROCESS.IDENTITY','LINUX.PROCESS.TREE','LINUX.PROCESS.HISTORY','LINUX.NETWORK.SOCKETS','LINUX.CONTAINER.NAMESPACES','LINUX.CONTAINER.MOUNTS'].includes(playbookId) || scope.pid !== undefined) {
    if (anchors.boot_ids.length !== 1) return NextResponse.json({ ok: false, error: 'INCIDENT_BOOT_ID_MISSING_OR_AMBIGUOUS' }, { status: 409 });
    if (scope.boot_id !== undefined && scope.boot_id !== anchors.boot_ids[0]) return NextResponse.json({ ok: false, error: 'BOOT_ID_MISMATCH' }, { status: 400 });
  }

  const admin = isAdmin(user.email, user.id, user.email_confirmed_at);
  let reservation: Awaited<ReturnType<typeof reserveApiQuota>> | null = null;
  if (!admin) {
    const { data: profile } = await session.from('profiles').select('tier').eq('id', user.id).maybeSingle();
    const tier = typeof profile?.tier === 'string' ? profile.tier.trim().toUpperCase().replace(/\s+/g, '_') : null;
    const plan = getCapabilities(tier);
    if (!plan.runtimeFleetEnabled || !plan.runtimeIncidentIntel) {
      return NextResponse.json({ ok: false, error: 'RUNTIME_INVESTIGATION_NOT_INCLUDED', message: 'This plan does not include Cloud-directed Runtime investigation tasks.' }, { status: 403 });
    }
    try { reservation = await reserveApiQuota(user.id, (tier || null) as PlanId | null); }
    catch { return NextResponse.json({ ok: false, error: 'ANALYSIS_QUOTA_UNAVAILABLE' }, { status: 503 }); }
    if (!reservation.allowed) return NextResponse.json({ ok: false, error: 'API_PULSE_LIMIT_REACHED', used: reservation.used, limit: reservation.limit }, { status: 429 });
  }

  const now = Date.now();
  const taskId = `inv_task_${randomBytes(12).toString('hex')}`;
  const nonce = randomBytes(16).toString('hex');
  const expiresAt = new Date(now + 15 * 60_000).toISOString();
  const expectedBootId = anchors.boot_ids.length === 1 ? anchors.boot_ids[0] : null;
  const { data: task, error } = await supabase.from('runtime_investigation_tasks').insert({
    task_id: taskId,
    organization_id: incident.organization_id,
    host_id: incident.host_id,
    incident_id: incident.id,
    playbook_id: playbook.playbook_id,
    playbook_version: playbook.version,
    governance_level: 'L0_PASSIVE_READ',
    scope,
    expected_boot_id: expectedBootId,
    nonce,
    timeout_ms: playbook.default_timeout_ms,
    max_output_bytes: playbook.max_output_bytes,
    created_by: user.id,
    expires_at: expiresAt,
  }).select('*').single();
  if (error || !task) {
    await reservation?.release();
    console.error('[runtime-task-enqueue] Durable queue insert failed', { code: error?.code, message: error?.message });
    return NextResponse.json({ ok: false, error: 'TASK_QUEUE_UNAVAILABLE' }, { status: 503 });
  }
  await reservation?.commit();
  return NextResponse.json({ ok: true, task: {
    task_id: task.task_id,
    incident_id: task.incident_id,
    host_id: host.id,
    playbook_id: task.playbook_id,
    governance_level: task.governance_level,
    scope: task.scope,
    nonce: task.nonce,
    status: task.status,
    created_at: task.created_at,
    expires_at: task.expires_at,
  }, billable_pulses: admin ? 0 : 1 }, { status: 201 });
}
