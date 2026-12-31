import { NextRequest, NextResponse } from 'next/server';
import { verifyRuntimeToken } from '@/lib/auth/runtime-tokens';
import { getSupabaseAdmin } from '@/lib/admin';
import { HOST_INVESTIGATION_PLAYBOOKS } from '@/lib/runtime/investigation-task-contract';

export async function POST(req: NextRequest) {
  const authHeader = req.headers.get('Authorization') || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();

  if (!token) {
    return NextResponse.json({ error: 'Missing bearer token' }, { status: 401 });
  }

  const host = await verifyRuntimeToken(token);
  if (!host) {
    return NextResponse.json({ error: 'Invalid or revoked runtime token' }, { status: 401 });
  }

  let body: Record<string, unknown> = {};
  try {
    body = await req.json();
  } catch {
    // Body is optional for simple ping
  }

  const updates: Record<string, unknown> = {
    last_heartbeat_at: new Date().toISOString(),
  };

  if (typeof body.status === 'string' && ['HEALTHY', 'DEGRADED', 'DISCONNECTED', 'CONTAINED'].includes(body.status)) {
    updates.status = body.status;
  }
  if (typeof body.kernel_version === 'string') updates.kernel_version = body.kernel_version.slice(0, 128);
  if (typeof body.tetragon_version === 'string') updates.tetragon_version = body.tetragon_version.slice(0, 64);
  if (typeof body.runtime_version === 'string') updates.runtime_version = body.runtime_version.slice(0, 64);
  if (typeof body.loss_events_count === 'number' && Number.isFinite(body.loss_events_count)) {
    updates.loss_events_count = Math.max(0, Math.floor(body.loss_events_count));
  }
  if (body.capabilities && typeof body.capabilities === 'object' && !Array.isArray(body.capabilities)) {
    const input = body.capabilities as Record<string, unknown>;
    const supported = Array.isArray(input.playbooks)
      ? input.playbooks.filter((item): item is string => typeof item === 'string' && HOST_INVESTIGATION_PLAYBOOKS.includes(item as typeof HOST_INVESTIGATION_PLAYBOOKS[number]))
      : [];
    updates.capabilities = {
      investigation_tasks: input.investigation_tasks === true,
      playbooks: input.investigation_tasks === true ? [...new Set(supported)] : [],
      runtime_version: typeof input.runtime_version === 'string' ? input.runtime_version.slice(0, 64) : null,
      reported_at: new Date().toISOString(),
    };
  }

  const supabase = getSupabaseAdmin();
  const { error: updateError } = await supabase.from('runtime_hosts').update(updates).eq('id', host.id);
  if (updateError) {
    console.error('[runtime-heartbeat] Host heartbeat update failed', { code: updateError.code, message: updateError.message });
    return NextResponse.json({ ok: false, error: 'HEARTBEAT_STORE_FAILED' }, { status: 503 });
  }

  return NextResponse.json({
    ok: true,
    host_id: host.host_id,
    device_name: host.device_name,
    environment: host.environment,
    status: updates.status || host.status,
  });
}
