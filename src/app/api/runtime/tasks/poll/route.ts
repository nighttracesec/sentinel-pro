import { NextRequest, NextResponse } from 'next/server';
import { verifyRuntimeToken } from '@/lib/auth/runtime-tokens';
import { getSupabaseAdmin } from '@/lib/admin';
import { HOST_INVESTIGATION_PLAYBOOKS } from '@/lib/runtime/investigation-task-contract';
import { PLAYBOOK_REGISTRY } from '@/lib/runtime/investigation-orchestrator';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  const authHeader = req.headers.get('Authorization') || '';
  const token = authHeader.match(/^Bearer\s+(.+)$/i)?.[1]?.trim() || '';
  if (!token) return NextResponse.json({ ok: false, error: 'MISSING_BEARER_TOKEN' }, { status: 401 });

  const host = await verifyRuntimeToken(token);
  if (!host) return NextResponse.json({ ok: false, error: 'INVALID_OR_REVOKED_RUNTIME_TOKEN' }, { status: 401 });

  const contentLength = Number(req.headers.get('content-length') || '0');
  if (contentLength > 8192) return NextResponse.json({ ok: false, error: 'POLL_REQUEST_TOO_LARGE' }, { status: 413 });
  let body: Record<string, unknown> = {};
  try {
    const parsed = await req.json();
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) body = parsed;
  } catch {
    return NextResponse.json({ ok: false, error: 'INVALID_JSON' }, { status: 400 });
  }

  const capabilities = body.capabilities && typeof body.capabilities === 'object' && !Array.isArray(body.capabilities)
    ? body.capabilities as Record<string, unknown> : {};
  const taskEnabled = capabilities.investigation_tasks === true;
  const requested = Array.isArray(capabilities.playbooks)
    ? capabilities.playbooks.filter((item): item is string => typeof item === 'string') : [];
  const supported = taskEnabled
    ? HOST_INVESTIGATION_PLAYBOOKS.filter((id) => requested.includes(id))
    : [];

  const supabase = getSupabaseAdmin();
  const now = new Date().toISOString();
  const { error: heartbeatError } = await supabase.from('runtime_hosts').update({
    last_heartbeat_at: now,
    capabilities: {
      investigation_tasks: taskEnabled,
      playbooks: supported,
      runtime_version: typeof body.agent_version === 'string' ? body.agent_version.slice(0, 64) : null,
      reported_at: now,
    },
  }).eq('id', host.id);
  if (heartbeatError) {
    console.error('[runtime-task-poll] Capability heartbeat update failed', { code: heartbeatError.code, message: heartbeatError.message });
    return NextResponse.json({ ok: false, error: 'HOST_HEARTBEAT_STORE_FAILED' }, { status: 503 });
  }

  if (!taskEnabled || supported.length === 0) {
    return NextResponse.json({ ok: true, host_id: host.host_id, polled_at: now, task_count: 0, tasks: [], state: 'TASK_EXECUTOR_DISABLED' });
  }

  const { data, error } = await supabase.rpc('claim_runtime_investigation_tasks', {
    p_runtime_host_id: host.id,
    p_supported_playbooks: supported,
    p_limit: 4,
  });
  if (error) {
    console.error('[runtime-task-poll] Durable task claim failed', { code: error.code, message: error.message });
    return NextResponse.json({ ok: false, error: 'TASK_QUEUE_UNAVAILABLE' }, { status: 503 });
  }

  const tasks = (Array.isArray(data) ? data : []).map((row: Record<string, unknown>) => {
    const playbook = PLAYBOOK_REGISTRY[String(row.playbook_id) as keyof typeof PLAYBOOK_REGISTRY];
    return {
      task_id: row.task_id,
      incident_id: row.incident_id,
      expected_boot_id: row.expected_boot_id,
      playbook_id: row.playbook_id,
      playbook_version: row.playbook_version,
      governance_level: row.governance_level,
      scope: row.scope && typeof row.scope === 'object' ? row.scope : {},
      nonce: row.nonce,
      created_at: row.created_at,
      expires_at: row.expires_at,
      timeout_ms: row.timeout_ms,
      max_output_bytes: row.max_output_bytes,
      attempt: row.attempt_count,
      limits: {
        timeout_ms: row.timeout_ms,
        max_output_bytes: row.max_output_bytes,
      },
      authorization: { level: 'L0_PASSIVE_READ', approval_mode: 'OPERATOR_DISPATCHED' },
      ...(playbook ? { title: playbook.title } : {}),
    };
  });

  return NextResponse.json({
    ok: true,
    host_id: host.host_id,
    polled_at: now,
    task_count: tasks.length,
    tasks,
    state: tasks.length ? 'TASKS_DISPATCHED' : 'NO_PENDING_TASKS',
  });
}
