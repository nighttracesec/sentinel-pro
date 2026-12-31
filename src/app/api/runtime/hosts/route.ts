import crypto from 'crypto';
import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { getSupabaseAdmin, isAdmin } from '@/lib/admin';
import { validateApiToken } from '@/lib/auth/api-tokens';
import { enrollRuntimeHost, revokeRuntimeHost, type RuntimeHostRecord } from '@/lib/auth/runtime-tokens';
import { getCapabilities } from '@/utils/planFeatures';
import { normalizeMachineName } from '@/lib/machine-tracking';
import { recordMachineActivity, resolveRequestMachine } from '@/lib/machine-activity';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

type Caller = { subjectId: string; isAdmin: boolean; caps: ReturnType<typeof getCapabilities> };

function withoutTokenHash(host: RuntimeHostRecord | Record<string, unknown>) {
  const copy = { ...(host as Record<string, unknown>) };
  delete copy.token_hash;
  return copy;
}

async function resolveCaller(request: NextRequest): Promise<{ ok: true; caller: Caller } | { ok: false; response: NextResponse }> {
  const authHeader = request.headers.get('authorization');

  if (authHeader) {
    if (!authHeader.startsWith('Bearer ')) {
      return { ok: false, response: NextResponse.json({ error: 'Invalid Authorization header' }, { status: 401 }) };
    }
    const rawToken = authHeader.slice(7).trim();
    if (!rawToken) {
      return { ok: false, response: NextResponse.json({ error: 'Invalid Bearer token' }, { status: 401 }) };
    }
    const token = await validateApiToken(rawToken);
    if (!token) {
      return { ok: false, response: NextResponse.json({ error: 'Unauthorized or expired token' }, { status: 401 }) };
    }
    const scopes = token.scopes ?? [];
    if (!scopes.includes('consumer') && !scopes.includes('runtime')) {
      return { ok: false, response: NextResponse.json({ error: 'Token lacks runtime or consumer scope' }, { status: 403 }) };
    }
    const adminDb = getSupabaseAdmin();
    const { data: profile } = await adminDb
      .from('profiles')
      .select('tier')
      .eq('id', token.subjectId)
      .maybeSingle();
    const tier = (profile as { tier?: string } | null)?.tier;
    const caps = getCapabilities(tier);
    if (!caps.runtimeFleetEnabled) {
      return { ok: false, response: NextResponse.json({ error: 'Runtime fleet not available for this plan' }, { status: 403 }) };
    }
    return { ok: true, caller: { subjectId: token.subjectId, isAdmin: false, caps } };
  }

  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) {
    return { ok: false, response: NextResponse.json({ error: 'Unauthorized' }, { status: 401 }) };
  }

  const emailConfirmedAt = (user as { email_confirmed_at?: string | null }).email_confirmed_at ?? null;
  if (isAdmin(user.email ?? undefined, user.id, emailConfirmedAt)) {
    return { ok: true, caller: { subjectId: user.id, isAdmin: true, caps: getCapabilities('ENTERPRISE') } };
  }

  const { data: profile } = await supabase
    .from('profiles')
    .select('tier')
    .eq('id', user.id)
    .single();
  const caps = getCapabilities((profile as { tier?: string } | null)?.tier);
  if (!caps.runtimeFleetEnabled) {
    return { ok: false, response: NextResponse.json({ error: 'Runtime fleet not available for this plan' }, { status: 403 }) };
  }

  return { ok: true, caller: { subjectId: user.id, isAdmin: false, caps } };
}

export async function GET(request: NextRequest) {
  const resolved = await resolveCaller(request);
  if (!resolved.ok) return resolved.response;
  const { caller } = resolved;

  const query = getSupabaseAdmin()
    .from('runtime_hosts')
    .select('*')
    .eq('organization_id', caller.subjectId)
    .order('last_heartbeat_at', { ascending: false });

  const { data: hosts, error } = await query;
  if (error) {
    return NextResponse.json({ error: 'Unable to list runtime hosts' }, { status: 500 });
  }

  return NextResponse.json({
    hosts: (hosts || []).map(withoutTokenHash),
    runtime_max_hosts: caller.caps.runtimeMaxHosts,
  });
}

export async function POST(request: NextRequest) {
  const resolved = await resolveCaller(request);
  if (!resolved.ok) return resolved.response;
  const { caller } = resolved;

  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const rawDevice = typeof body.deviceName === 'string' ? body.deviceName : typeof body.device_name === 'string' ? body.device_name : '';
  const deviceName = rawDevice.trim().slice(0, 128);
  if (!deviceName) {
    return NextResponse.json({ error: 'deviceName is required' }, { status: 400 });
  }

  const rawHostId = typeof body.hostId === 'string' ? body.hostId : typeof body.host_id === 'string' ? body.host_id : '';
  const hostId = (rawHostId.trim() || `host_${crypto.randomUUID()}`).slice(0, 128);

  const validEnvs = ['production', 'staging', 'development', 'ai_runner'] as const;
  type ValidEnv = (typeof validEnvs)[number];
  const environment: ValidEnv = validEnvs.includes(body.environment as ValidEnv)
    ? (body.environment as ValidEnv)
    : 'production';

  if (!caller.isAdmin) {
    const adminDb = getSupabaseAdmin();
    const { data: existingHost, error: existingError } = await adminDb
      .from('runtime_hosts')
      .select('id')
      .eq('organization_id', caller.subjectId)
      .eq('host_id', hostId)
      .is('revoked_at', null)
      .maybeSingle();
    const { count, error: countError } = await adminDb
      .from('runtime_hosts')
      .select('id', { count: 'exact', head: true })
      .eq('organization_id', caller.subjectId)
      .is('revoked_at', null);
    if (countError || existingError) {
      return NextResponse.json({ error: 'Unable to verify runtime host quota' }, { status: 500 });
    }
    if (!existingHost && (count || 0) >= caller.caps.runtimeMaxHosts) {
      return NextResponse.json({ error: 'Runtime host limit reached', limit: caller.caps.runtimeMaxHosts }, { status: 403 });
    }
  }

  try {
    const result = await enrollRuntimeHost({
      organizationId: caller.subjectId,
      deviceName,
      hostId,
      environment,
      platformOs: typeof body.platformOs === 'string' ? body.platformOs.slice(0, 64) : 'Linux',
      kernelVersion: typeof body.kernelVersion === 'string' ? body.kernelVersion.slice(0, 64) : undefined,
      tetragonVersion: typeof body.tetragonVersion === 'string' ? body.tetragonVersion.slice(0, 64) : undefined,
      runtimeVersion: typeof body.runtimeVersion === 'string' ? body.runtimeVersion.slice(0, 64) : undefined,
    });

    const requestMachine = resolveRequestMachine(request.headers);
    const normalizedDevice = normalizeMachineName(deviceName);
    await recordMachineActivity({
      userId: caller.subjectId,
      machine: {
        ...requestMachine,
        machineName: normalizedDevice || requestMachine.machineName,
        module: 'runtime',
      },
      eventType: 'runtime.host.enroll',
      resource: hostId,
      metadata: { device_name: deviceName, environment },
    });

    return NextResponse.json({
      ok: true,
      token: result.token,
      host: withoutTokenHash(result.host),
    });
  } catch {
    return NextResponse.json({ error: 'Failed to enroll host' }, { status: 500 });
  }
}

export async function DELETE(request: NextRequest) {
  const resolved = await resolveCaller(request);
  if (!resolved.ok) return resolved.response;
  const { caller } = resolved;

  const id = new URL(request.url).searchParams.get('id');
  if (!id) {
    return NextResponse.json({ error: 'Missing host id parameter' }, { status: 400 });
  }

  const success = await revokeRuntimeHost(id, caller.subjectId);
  if (success) {
    await recordMachineActivity({
      userId: caller.subjectId,
      machine: { ...resolveRequestMachine(request.headers), module: 'runtime' },
      eventType: 'runtime.host.revoke',
      resource: id,
    });
  }
  return NextResponse.json({ ok: success });
}
