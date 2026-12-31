/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { NextRequest, NextResponse } from 'next/server';
import { createClient as createServerClient } from '@/utils/supabase/server';
import { getSupabaseAdmin } from '@/lib/admin';
import { getAuthUser } from '@/lib/plan-gate';
import { getDb } from '@/lib/local-db';
import { applyTransition } from '@/lib/billing/service';

export async function GET(_request: NextRequest) {
  const authUser = await getAuthUser();
  if (!authUser) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const userId = authUser.subjectId;

  let profile: { tier: string; subscription_start: string | null; subscription_end: string | null; scheduled_tier: string | null } | null = null;

  if (authUser.provider === 'PAYPAL') {
    const db = getDb();
    const localProfile = db.prepare('SELECT tier, subscription_start, subscription_end, scheduled_tier FROM profiles WHERE id = ?').get(userId) as typeof profile | undefined;
    profile = localProfile || null;
  } else {
    const supabase = await createServerClient();
    const { data } = await supabase
      .from('profiles')
      .select('tier, subscription_start, subscription_end, scheduled_tier')
      .eq('id', userId)
      .single();
    profile = data;
  }

  if (!profile) {
    return NextResponse.json(
      { error: 'Profile not found' },
      { status: 404 },
    );
  }

  let { tier, scheduled_tier } = profile;
  const { subscription_start, subscription_end } = profile;
  let downgradeApplied = false;

  if (scheduled_tier && subscription_end && new Date(subscription_end) < new Date()) {
    const admin = getSupabaseAdmin();
    await applyTransition({
      userId,
      event: 'DOWNGRADE',
      origin: 'system',
      fromTier: tier,
      toTier: scheduled_tier,
      clearScheduledTier: true,
      reason: 'auto-downgrade applied on subscription read after subscription_end',
      auditAction: 'AUTO_DOWNGRADE',
      auditResourceType: 'BILLING',
    }, admin);

    tier = scheduled_tier;
    scheduled_tier = null;
    downgradeApplied = true;
  }

  return NextResponse.json({
    tier,
    subscriptionStart: subscription_start,
    subscriptionEnd: subscription_end,
    scheduledTier: scheduled_tier,
    downgradeApplied,
  });
}
