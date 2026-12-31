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

  const admin = getSupabaseAdmin();
  const { data: profiles } = await admin
    .from('profiles')
    .select('id, email, username, tier, subscription_start, subscription_end, scheduled_tier, created_at')
    .order('created_at', { ascending: false });

  if (!profiles) {
    return NextResponse.json({ error: 'Failed to fetch profiles' }, { status: 500 });
  }

  let filtered = profiles;
  if (search) {
    filtered = profiles.filter(p =>
      (p.email?.toLowerCase().includes(search)) ||
      (p.username?.toLowerCase().includes(search)) ||
      (p.id?.toLowerCase().includes(search))
    );
  }

  return NextResponse.json(filtered);
}
