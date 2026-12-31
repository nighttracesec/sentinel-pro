import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { getPayPalSession } from '@/lib/session';
import { fetchWithTimeout, getPayPalApiUrl } from '@/lib/http';
import { csrfGuard } from '@/lib/csrf';
import { PAYPAL_PLAN_IDS } from '@/lib/billing/paypal-plans';
import type { PlanId } from '@/utils/planFeatures';

async function getAccessToken(): Promise<string> {
  const clientId = process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID;
  const secret = process.env.PAYPAL_CLIENT_SECRET;
  if (!clientId || !secret) throw new Error('Missing PayPal credentials');
  const auth = Buffer.from(`${clientId}:${secret}`).toString('base64');

  const res = await fetchWithTimeout(`${getPayPalApiUrl()}/v1/oauth2/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${auth}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: 'grant_type=client_credentials',
    timeout: 10000,
  });

  const data = await res.json();
  return data.access_token;
}

export async function POST(req: NextRequest) {
  const csrf = csrfGuard(req);
  if (csrf) return csrf;
  try {
    const supabase = await createSupabaseServer();
    const { data: { user: supabaseUser } } = await supabase.auth.getUser();
    const paypalSession = await getPayPalSession();
    const sessionUserId = supabaseUser?.id || paypalSession?.userId;

    const { planName, userId } = await req.json();

    if (!sessionUserId || sessionUserId !== userId) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 403 });
    }

    const planId = typeof planName === 'string' ? PAYPAL_PLAN_IDS[planName as PlanId] : undefined;
    if (!planId) {
      return NextResponse.json({ error: 'Invalid plan' }, { status: 400 });
    }
    if (!userId) {
      return NextResponse.json({ error: 'Missing userId' }, { status: 400 });
    }

    const token = await getAccessToken();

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
          payment_method: {
            payer_selected: 'PAYPAL',
            payee_preferred: 'IMMEDIATE_PAYMENT_REQUIRED',
          },
          return_url: `${(process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app').trim().replace(/\/$/, '')}/dashboard`,
          cancel_url: `${(process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app').trim().replace(/\/$/, '')}/`,
        },
      }),
      timeout: 15000,
    });

    const subscription = await res.json();

    if (!res.ok) {
      console.error('[PAYPAL] Create subscription error:', subscription.name, subscription.message);
      return NextResponse.json(
        { error: 'Failed to create subscription' },
        { status: 400 }
      );
    }

    return NextResponse.json({
      id: subscription.id,
      status: subscription.status,
      links: subscription.links,
    });
  } catch (error) {
    console.error('[PAYPAL]', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
