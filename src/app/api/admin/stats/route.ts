import { NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';

export async function GET() {
  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || !isAdmin(user.email, user.id, user.email_confirmed_at)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 403 });
  }

  const admin = getSupabaseAdmin();

  const { data: profiles } = await admin
    .from('profiles')
    .select('tier, subscription_start, subscription_end, created_at');

  if (!profiles) {
    return NextResponse.json({ error: 'Failed to fetch profiles' }, { status: 500 });
  }

  const totalUsers = profiles.length;
  const byPlan: Record<string, number> = {};
  let activeSubscriptions = 0;
  let delinquent = 0;
  const now = new Date();
  const dailySignups: Record<string, number> = {};

  for (const p of profiles) {
    byPlan[p.tier] = (byPlan[p.tier] || 0) + 1;

    if (p.subscription_end && new Date(p.subscription_end) > now) {
      activeSubscriptions++;
    }

    if (p.subscription_end && new Date(p.subscription_end) < now && p.tier !== 'FREE') {
      delinquent++;
    }

    if (p.created_at) {
      const day = p.created_at.split('T')[0];
      dailySignups[day] = (dailySignups[day] || 0) + 1;
    }
  }

  return NextResponse.json({
    totalUsers,
    byPlan,
    activeSubscriptions,
    delinquent,
    dailySignups,
  });
}
