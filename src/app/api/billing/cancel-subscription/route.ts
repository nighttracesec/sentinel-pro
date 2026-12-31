/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { getDb } from '@/lib/local-db';
import { getAuthUser, getLocalUserPlan, getUserPlanFromSupabase, normalizeTier } from '@/lib/plan-gate';
import { PLAN_ORDER } from '@/utils/planFeatures';
import { fetchWithTimeout, getPayPalApiUrl } from '@/lib/http';
import { csrfGuard } from '@/lib/csrf';
import { applyTransition } from '@/lib/billing/service';

function getSupabase() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) return null;
  return createClient(url, key);
}

async function getPayPalAccessToken(): Promise<string> {
  const clientId = process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID;
  const secret = process.env.PAYPAL_CLIENT_SECRET;
  if (!clientId || !secret) throw new Error('Missing PayPal credentials');
  const auth = Buffer.from(`${clientId}:${secret}`).toString('base64');
  const res = await fetchWithTimeout(`${getPayPalApiUrl()}/v1/oauth2/token`, {
    method: 'POST',
    headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=client_credentials',
    timeout: 10000,
  });
  if (!res.ok) throw new Error('PayPal token failed');
  return (await res.json()).access_token;
}

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required' }, { status: 401 });
  }

  // Always use canonical subject id (from getAuthUser) for profile lookups
  const profileId = user.subjectId;

  let currentPlan = await getLocalUserPlan(profileId);
  if (!currentPlan) {
    const supabasePlan = await getUserPlanFromSupabase(profileId);
    if (supabasePlan) currentPlan = supabasePlan;
  }
  if (!currentPlan) {
    return NextResponse.json({ error: 'No active subscription to cancel' }, { status: 400 });
  }

  try {
    const db = getDb();
    let profile = db.prepare('SELECT paypal_subscription_id, tier FROM profiles WHERE id = ?').get(profileId) as { paypal_subscription_id: string; tier: string } | undefined;

    if (!profile) {
      const supabase = getSupabase();
      if (supabase) {
        const { data: supabaseProfile } = await supabase
          .from('profiles')
          .select('paypal_subscription_id, tier')
          .eq('id', profileId)
          .single();
        if (supabaseProfile) {
          db.prepare('INSERT OR IGNORE INTO profiles (id, tier, paypal_subscription_id, updated_at) VALUES (?, ?, ?, datetime(\'now\'))')
            .run(profileId, supabaseProfile.tier || 'FREE', supabaseProfile.paypal_subscription_id);
          profile = supabaseProfile as { paypal_subscription_id: string; tier: string };
        }
      }
    }

    const subscriptionId = profile?.paypal_subscription_id;

    if (subscriptionId) {
      const token = await getPayPalAccessToken();
      const cancelRes = await fetchWithTimeout(`${getPayPalApiUrl()}/v1/billing/subscriptions/${subscriptionId}/cancel`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          reason: 'Cancelled by user from dashboard',
        }),
        timeout: 10000,
      });

      if (!cancelRes.ok && cancelRes.status !== 404) {
        const text = await cancelRes.text();
        console.error('[CANCEL] PayPal cancel failed:', cancelRes.status, text);
        return NextResponse.json({ error: 'Failed to cancel PayPal subscription. Please try again or contact support.' }, { status: 502 });
      }
    }

    // Downgrade to FREE through the Billing Service — the single write path
    const supabase = getSupabase();
    const result = await applyTransition({
      userId: profileId,
      event: 'DOWNGRADE',
      origin: 'manual',
      fromTier: profile?.tier ?? currentPlan,
      toTier: 'FREE',
      clearPaypalSubscriptionId: true,
      paypalSubscriptionId: subscriptionId ?? null,
      subscriptionEnd: new Date().toISOString(),
      reason: 'cancelled by user from dashboard',
      metadata: { previousPlan: currentPlan },
      auditAction: 'SUBSCRIPTION_CANCELLED',
      auditResourceType: 'BILLING',
    }, supabase);

    if (!result.success) {
      console.error('[CANCEL] Supabase update failed:', result.error);
      return NextResponse.json({ error: 'Failed to update subscription. Please try again.' }, { status: 502 });
    }

    return NextResponse.json({
      success: true,
      message: 'Subscription cancelled. You have been downgraded to FREE.',
      previous_plan: currentPlan,
    });
  } catch (error) {
    console.error('[CANCEL] Error:', error);
    return NextResponse.json({ error: 'Cancellation failed' }, { status: 500 });
  }
}
