/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/local-db';
import { getAuthUser, getLocalUserPlan, normalizeTier } from '@/lib/plan-gate';
import { PLAN_ORDER, type PlanId } from '@/utils/planFeatures';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';
import { getPayPalSession } from '@/lib/session';
import { createClient } from '@supabase/supabase-js';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { fetchWithTimeout, getPayPalApiUrl } from '@/lib/http';
import { sendAlert } from '@/lib/notifier';
import { csrfGuard } from '@/lib/csrf';
import { applyTransition } from '@/lib/billing/service';
import { PAYPAL_PLAN_IDS } from '@/lib/billing/paypal-plans';

async function getAccessToken(): Promise<string> {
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
  const supabase = await createSupabaseServer();
  const { data: { user: supabaseUser } } = await supabase.auth.getUser();

  const paypalSession = await getPayPalSession();
  const userId = supabaseUser?.id || paypalSession?.userId;
  const userEmail = supabaseUser?.email;

  if (!userId) {
    return NextResponse.json({ error: 'Authentication required' }, { status: 401 });
  }

  const body = await request.json();
  const rawPlan = body?.newPlan;
  if (!rawPlan || !PLAN_ORDER.includes(rawPlan as PlanId)) {
    return NextResponse.json({ error: 'Invalid plan' }, { status: 400 });
  }
  const newPlan = rawPlan as PlanId;

  // Use anon-key client for reads when possible (RLS enforces user isolation)
  const profileQuery = supabaseUser
    ? supabase.from('profiles').select('tier, paypal_subscription_id, subscription_end').eq('id', userId).single()
    : getSupabaseAdmin().from('profiles').select('tier, paypal_subscription_id, subscription_end').eq('id', userId).single();

  const { data: profile } = await profileQuery;

  const rawTier = profile?.tier ? normalizeTier(profile.tier) : null;
  if (!rawTier || rawTier === 'FREE' || !PLAN_ORDER.includes(rawTier as PlanId)) {
    return NextResponse.json({ error: 'No active subscription. Please subscribe first.', redirectToSubscribe: true }, { status: 400 });
  }

  const currentTier = rawTier as PlanId;
  const currentSubId = profile?.paypal_subscription_id;

  const currentIdx = PLAN_ORDER.indexOf(currentTier);
  const newIdx = PLAN_ORDER.indexOf(newPlan);

  // Admin bypass
  const admin = getSupabaseAdmin();
  if (isAdmin(userEmail, userId, supabaseUser?.email_confirmed_at)) {
    await applyTransition({
      userId: userId!,
      event: 'ADMIN_ADJUSTMENT',
      origin: 'admin',
      fromTier: currentTier,
      toTier: newPlan,
      actorUserId: userId!,
      reason: 'admin bypass on change-plan',
      metadata: { method: 'admin_bypass' },
      auditAction: 'ADMIN_TIER_CHANGE',
      auditResourceType: 'BILLING',
    }, admin);
    return NextResponse.json({ success: true, method: 'admin_bypass', tier: newPlan });
  }

  if (newIdx > currentIdx) {
    // C-10: Cancel old subscription before creating new one — fail hard if cancel fails
    if (currentSubId) {
      const token = await getAccessToken();
      const cancelRes = await fetchWithTimeout(`${getPayPalApiUrl()}/v1/billing/subscriptions/${currentSubId}/cancel`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Upgraded to higher plan' }),
        timeout: 10000,
      });
      if (!cancelRes.ok) {
        const cancelBody = await cancelRes.text();
        console.error('[CHANGE-PLAN] Failed to cancel old subscription:', cancelBody);
        return NextResponse.json({ error: 'Failed to cancel existing subscription. Please cancel manually via PayPal before upgrading.' }, { status: 400 });
      }
    }

    // Upgrade: create new PayPal subscription
    const token = await getAccessToken();
    const planId = PAYPAL_PLAN_IDS[newPlan];
    if (!planId) {
      return NextResponse.json({ error: 'PayPal plan not configured' }, { status: 500 });
    }

    const res = await fetchWithTimeout(`${getPayPalApiUrl()}/v1/billing/subscriptions`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        Prefer: 'return=representation',
      },
      body: JSON.stringify({
        plan_id: planId,
        custom_id: userId,
        application_context: {
          brand_name: 'Sentinel Security',
          locale: 'en-US',
          shipping_preference: 'NO_SHIPPING',
          user_action: 'SUBSCRIBE_NOW',
          payment_method: { payer_selected: 'PAYPAL', payee_preferred: 'IMMEDIATE_PAYMENT_REQUIRED' },
          return_url: `${(process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app').trim()}/dashboard`,
          cancel_url: `${(process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app').trim()}/`,
        },
      }),
      timeout: 15000,
    });

    const subscription = await res.json();
    if (!res.ok) {
      console.error('[CHANGE-PLAN] PayPal create subscription error:', subscription.name, subscription.message);
      return NextResponse.json({ error: 'Failed to create PayPal subscription' }, { status: 400 });
    }

    const approveLink = subscription.links?.find((l: { rel: string }) => l.rel === 'approve')?.href;

    // C-9: Clear scheduled_tier on upgrade to prevent stale cron revert
    // C-8: Do NOT optimistically set tier — wait for ACTIVATED webhook to confirm payment
    await applyTransition({
      userId,
      event: 'UPGRADE',
      origin: 'manual',
      fromTier: null,
      toTier: null,
      clearScheduledTier: true,
      reason: 'cleared scheduled downgrade on upgrade request (tier activates once payment is confirmed)',
      auditAction: 'UPGRADE_REQUESTED',
      auditResourceType: 'BILLING',
    }, admin);

    return NextResponse.json({
      success: true,
      method: 'upgrade',
      subscriptionId: subscription.id,
      approveLink,
      message: 'New subscription created. Please approve via PayPal. Tier will activate once payment is confirmed.',
    });
  }

  if (newIdx < currentIdx) {
    // Downgrade: schedule at end of billing period
    let subscriptionEnd = profile?.subscription_end;

    // If PayPal user has no subscription_end, assume 30-day billing cycle
    if (!subscriptionEnd && currentSubId) {
      subscriptionEnd = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
    }

    if (!subscriptionEnd || new Date(subscriptionEnd) < new Date()) {
      // No active subscription or already expired — immediate downgrade
      await applyTransition({
        userId,
        event: 'DOWNGRADE',
        origin: 'manual',
        fromTier: currentTier,
        toTier: newPlan,
        clearScheduledTier: true,
        reason: 'immediate downgrade: no active subscription or already expired',
        auditAction: 'IMMEDIATE_DOWNGRADE',
        auditResourceType: 'BILLING',
      }, admin);
      return NextResponse.json({ success: true, method: 'immediate_downgrade', tier: newPlan });
    }

    await applyTransition({
      userId,
      event: 'DOWNGRADE',
      origin: 'manual',
      fromTier: currentTier,
      toTier: currentTier,
      scheduledTier: newPlan,
      reason: 'scheduled downgrade effective at end of billing period',
      metadata: { effectiveDate: subscriptionEnd },
      auditAction: 'SCHEDULED_DOWNGRADE',
      auditResourceType: 'BILLING',
    }, admin);
    return NextResponse.json({
      success: true,
      method: 'scheduled_downgrade',
      tier: currentTier,
      scheduledTier: newPlan,
      effectiveDate: subscriptionEnd,
    });
  }

  return NextResponse.json({ success: true, message: 'Already on this plan' });
}
