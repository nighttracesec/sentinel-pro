import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';
import { getCapabilities } from '@/utils/planFeatures';

async function checkRuntimeAccess() {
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

export async function GET(req: NextRequest) {
  const auth = await checkRuntimeAccess();
  if (!auth) {
    return NextResponse.json({ error: 'Access denied: Enterprise plan required' }, { status: 403 });
  }

  const { searchParams } = new URL(req.url);
  const hostId = searchParams.get('host_id');
  const severity = searchParams.get('severity');
  const startDate = searchParams.get('start_date');
  const endDate = searchParams.get('end_date');
  const limit = Math.min(200, Math.max(1, parseInt(searchParams.get('limit') || '50', 10)));

  const supabase = getSupabaseAdmin();
  let query = supabase
    .from('runtime_incidents')
    .select('*, runtime_hosts!inner(device_name, host_id, environment)')
    .order('created_at', { ascending: false })
    .limit(limit);

  if (!auth.isAdmin) {
    query = query.eq('organization_id', auth.user.id);
  }

  if (hostId) query = query.eq('host_id', hostId);
  if (severity) query = query.eq('severity', severity);
  if (startDate) query = query.gte('created_at', startDate);
  if (endDate) query = query.lte('created_at', endDate);

  const { data: incidents, error } = await query;

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  return NextResponse.json({ incidents: incidents || [], analysis_available: auth.caps.runtimeIncidentIntel });
}

export async function DELETE(req: NextRequest) {
  const auth = await checkRuntimeAccess();
  if (!auth) {
    return NextResponse.json({ error: 'Access denied: Enterprise plan required' }, { status: 403 });
  }

  const { searchParams } = new URL(req.url);
  const singleId = searchParams.get('id');
  const purgeAllParam = searchParams.get('all') === 'true';

  let body: { ids?: string[]; all?: boolean } = {};
  try {
    body = await req.json();
  } catch {
    // Handled via URL params
  }

  const supabase = getSupabaseAdmin();
  const isPurgeAll = purgeAllParam || body.all === true;

  if (isPurgeAll) {
    let deleteQuery = supabase.from('runtime_incidents').delete();
    if (!auth.isAdmin) {
      deleteQuery = deleteQuery.eq('organization_id', auth.user.id);
    }

    const { data, error, count } = await deleteQuery
      .neq('id', '00000000-0000-0000-0000-000000000000')
      .select('id');

    if (error) {
      return NextResponse.json({ error: error.message }, { status: 500 });
    }

    const deletedCount = data?.length ?? count ?? 0;
    return NextResponse.json({
      success: true,
      action: 'PURGE_ALL',
      deleted_count: deletedCount,
      deleted_ids: data?.map(d => d.id) || [],
      message: `Permanently purged ${deletedCount} incident(s) from database.`,
      timestamp: new Date().toISOString(),
    });
  }

  const targetIds = (Array.isArray(body.ids) && body.ids.length > 0)
    ? body.ids
    : (singleId ? [singleId] : []);

  if (targetIds.length === 0) {
    return NextResponse.json({ error: 'No incident IDs supplied for deletion.' }, { status: 400 });
  }

  let deleteQuery = supabase.from('runtime_incidents').delete();
  if (!auth.isAdmin) {
    deleteQuery = deleteQuery.eq('organization_id', auth.user.id);
  }

  const { data, error } = await deleteQuery.in('id', targetIds).select('id');

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  const deletedCount = data?.length || 0;
  return NextResponse.json({
    success: true,
    action: 'DELETE_BATCH',
    deleted_count: deletedCount,
    deleted_ids: data?.map(d => d.id) || targetIds,
    message: `Successfully deleted ${deletedCount} incident(s) from database.`,
    timestamp: new Date().toISOString(),
  });
}
