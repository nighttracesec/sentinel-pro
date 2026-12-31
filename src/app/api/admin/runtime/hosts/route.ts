import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';
import { enrollRuntimeHost, revokeRuntimeHost } from '@/lib/auth/runtime-tokens';
import { getCapabilities } from '@/utils/planFeatures';

type RuntimeAccess = {
  user: { id: string };
  isAdmin: boolean;
  caps: ReturnType<typeof getCapabilities>;
};

async function checkRuntimeAccess(): Promise<RuntimeAccess | null> {
  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return null;

  if (isAdmin(user.email, user.id, user.email_confirmed_at)) {
    return { user, isAdmin: true, caps: getCapabilities('ENTERPRISE') };
  }

  const { data: profile } = await supabase
    .from('profiles')
    .select('tier')
    .eq('id', user.id)
    .single();

  const profileData = profile as { tier?: string } | null;
  const caps = getCapabilities(profileData?.tier);
  if (caps.runtimeFleetEnabled) {
    return { user, isAdmin: false, caps };
  }

  return null;
}

export async function GET() {
  const auth = await checkRuntimeAccess();
  if (!auth) {
    return NextResponse.json({ error: 'Access denied' }, { status: 403 });
  }

  const supabase = getSupabaseAdmin();
  let query = supabase
    .from('runtime_hosts')
    .select('*')
    .order('last_heartbeat_at', { ascending: false });

  if (!auth.isAdmin) {
    query = query.eq('organization_id', auth.user.id);
  }

  const { data: hosts, error } = await query;

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  return NextResponse.json({ hosts: hosts || [], runtime_max_hosts: auth.isAdmin ? 25 : auth.caps.runtimeMaxHosts });
}

export async function POST(req: NextRequest) {
  const auth = await checkRuntimeAccess();
  if (!auth) {
    return NextResponse.json({ error: 'Access denied' }, { status: 403 });
  }

  let body: Record<string, string>;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const deviceName = body.deviceName || body.device_name;
  const hostId = body.hostId || body.host_id || `host_${Date.now()}`;
  const validEnvs = ['production', 'staging', 'development', 'ai_runner'] as const;
  type ValidEnv = (typeof validEnvs)[number];
  const environment: ValidEnv = validEnvs.includes(body.environment as ValidEnv)
    ? (body.environment as ValidEnv)
    : 'production';

  const targetOrgId = auth.isAdmin && (body.organizationId || body.organization_id)
    ? (body.organizationId || body.organization_id)
    : auth.user.id;

  if (!deviceName) {
    return NextResponse.json({ error: 'deviceName is required' }, { status: 400 });
  }

  if (!auth.isAdmin) {
    const adminDb = getSupabaseAdmin();
    const { data: existingHost, error: existingError } = await adminDb
      .from('runtime_hosts')
      .select('id')
      .eq('organization_id', targetOrgId)
      .eq('host_id', hostId)
      .is('revoked_at', null)
      .maybeSingle();
    const { count, error: countError } = await adminDb
      .from('runtime_hosts')
      .select('id', { count: 'exact', head: true })
      .eq('organization_id', targetOrgId)
      .is('revoked_at', null);
    if (countError || existingError) return NextResponse.json({ error: 'Unable to verify runtime host quota' }, { status: 500 });
    if (!existingHost && (count || 0) >= auth.caps.runtimeMaxHosts) {
      return NextResponse.json({ error: 'Runtime host limit reached', limit: auth.caps.runtimeMaxHosts }, { status: 403 });
    }
  }

  try {
    const result = await enrollRuntimeHost({
      organizationId: targetOrgId,
      deviceName,
      hostId,
      environment,
      platformOs: body.platformOs || 'Linux',
    });

    return NextResponse.json({
      ok: true,
      token: result.token,
      host: result.host,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Failed to enroll host';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}

export async function DELETE(req: NextRequest) {
  const auth = await checkRuntimeAccess();
  if (!auth) {
    return NextResponse.json({ error: 'Access denied: Enterprise plan required' }, { status: 403 });
  }

  const { searchParams } = new URL(req.url);
  const hostId = searchParams.get('id');

  if (!hostId) {
    return NextResponse.json({ error: 'Missing host id parameter' }, { status: 400 });
  }

  const success = await revokeRuntimeHost(hostId, auth.isAdmin ? undefined : auth.user.id);
  return NextResponse.json({ ok: success });
}
