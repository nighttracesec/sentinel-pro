import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';

export async function GET(request: NextRequest) {
  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || !isAdmin(user.email, user.id, user.email_confirmed_at)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 403 });
  }

  const { searchParams } = new URL(request.url);
  const search = searchParams.get('search')?.toLowerCase();
  const limit = Math.min(Number(searchParams.get('limit')) || 100, 500);

  const admin = getSupabaseAdmin();

  const { data: logs, error } = await admin
    .from('audit_logs')
    .select('id, user_id, action, resource_type, resource_id, metadata, created_at')
    .order('created_at', { ascending: false })
    .limit(limit);

  if (error) {
    console.error('[ADMIN] Audit log fetch error:', error);
    return NextResponse.json({ error: 'Failed to fetch audit logs' }, { status: 500 });
  }

  if (!logs) {
    return NextResponse.json([]);
  }

  let filtered = logs;
  if (search) {
    filtered = logs.filter(l =>
      l.user_id?.toLowerCase().includes(search) ||
      l.action?.toLowerCase().includes(search) ||
      l.resource_type?.toLowerCase().includes(search) ||
      l.resource_id?.toLowerCase().includes(search)
    );
  }

  return NextResponse.json(filtered);
}
