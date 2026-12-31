import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';
import { verifyAuditChain } from '@/lib/audit';

export async function GET(request: NextRequest) {
  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || !isAdmin(user.email, user.id, user.email_confirmed_at)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 403 });
  }

  const limit = Math.min(Number(new URL(request.url).searchParams.get('limit')) || 100, 1000);

  const admin = getSupabaseAdmin();
  const result = await verifyAuditChain(admin, limit);

  return NextResponse.json(result);
}
