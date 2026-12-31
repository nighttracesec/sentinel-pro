import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { getDb } from '@/lib/local-db';
import { fetchWithTimeout, getPayPalApiUrl } from '@/lib/http';
import { sendAlert } from '@/lib/notifier';
import { applyTransition, getTier } from '@/lib/billing/service';
import { claimWebhookEvent, finishWebhookEvent } from '@/lib/billing/webhook-idempotency';
import { getPayPalTier } from '@/lib/billing/paypal-plans';

const PAYPAL_WEBHOOK_ID = process.env.PAYPAL_WEBHOOK_ID;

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
  const apiUrl = getPayPalApiUrl();
  
  const res = await fetchWithTimeout(`${apiUrl}/v1/oauth2/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${auth}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: 'grant_type=client_credentials',
    timeout: 10000,
  });
  
  if (!res.ok) throw new Error('Failed to get PayPal token');
  const data = await res.json();
  return data.access_token;
}

async function verifyWebhookSignature(req: NextRequest, body: string): Promise<boolean> {
  if (!PAYPAL_WEBHOOK_ID) {
    console.error('[SECURITY] PAYPAL_WEBHOOK_ID missing. Rejecting webhook.');
    throw new Error('Webhook ID not configured');
  }

  const token = await getPayPalAccessToken();
  const apiUrl = getPayPalApiUrl();

  const verification = await fetchWithTimeout(
    `${apiUrl}/v1/notifications/verify-webhook-signature`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        auth_algo: req.headers.get('paypal-auth-algo'),
        cert_url: req.headers.get('paypal-cert-url'),
        transmission_id: req.headers.get('paypal-transmission-id'),
        transmission_sig: req.headers.get('paypal-transmission-sig'),
        transmission_time: req.headers.get('paypal-transmission-time'),
        webhook_id: PAYPAL_WEBHOOK_ID,
        webhook_event: JSON.parse(body),
      }),
      timeout: 10000,
    }
  );

  if (!verification.ok) return false;
  const result = await verification.json();
  return result.verification_status === 'SUCCESS';
}

export async function POST(req: NextRequest) {
  const body = await req.text();

  let event;
  try {
    event = JSON.parse(body);
  } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }

  try {
    const isValid = await verifyWebhookSignature(req, body);
    if (!isValid) {
      console.warn(`[SECURITY] Invalid webhook signature detected for event ${event.id}`);
      sendAlert({ severity: 'critical', title: 'Invalid PayPal webhook signature', message: `Event ${event.id} rejected — possible spoofing attempt`, metadata: { eventType: event.event_type, eventId: event.id } });
      return NextResponse.json({ error: 'Invalid signature' }, { status: 401 });
    }
  } catch (error) {
    console.error('[PAYPAL WEBHOOK] Signature verification error:', error);
    sendAlert({ severity: 'error', title: 'PayPal webhook verification failed', message: `Event ${event.id} could not be verified`, metadata: { error: error instanceof Error ? error.message : 'unknown' } });
    return NextResponse.json({ error: 'Verification failed' }, { status: 500 });
  }

  const eventType = event.event_type;
  const eventId = event.id;

  const supabase = getSupabase();
  if (!supabase) {
    console.warn('[PAYPAL WEBHOOK] Supabase not available — operating in local-only mode (no audit trail, degraded idempotency). Set SUPABASE_SERVICE_ROLE_KEY and NEXT_PUBLIC_SUPABASE_URL.');
  }

  // Idempotency claim via Supabase (atomic RPC — no TOCTOU race). The row is
  // created as PROCESSING, marked COMPLETED only after successful processing,
  // and handed back to a retry when the previous delivery FAILED. This avoids
  // both double-application and swallowed retries.
  if (supabase) {
    const claim = await claimWebhookEvent(supabase, eventId, eventType);
    if (claim.error) {
      console.error(`[PAYPAL WEBHOOK] Idempotency claim failed:`, claim.error);
      return NextResponse.json({ error: 'Idempotency store unavailable' }, { status: 500 });
    }
    if (claim.result === 'COMPLETED') {
      console.log(`[PAYPAL WEBHOOK] Event ${eventId} already handled (COMPLETED). Idempotency triggered.`);
      return NextResponse.json({ received: true });
    }
    if (claim.result === 'IN_FLIGHT') {
      // 503 (not 200) so PayPal re-delivers after the in-flight claim finishes or
      // its lease expires. A 200 here stops retries and would permanently swallow
      // the event if the first delivery crashed between claim and finish.
      console.log(`[PAYPAL WEBHOOK] Event ${eventId} is being processed by another delivery (IN_FLIGHT). Returning 503 to trigger a retry.`);
      return NextResponse.json({ error: 'Event already in flight — retry later' }, { status: 503 });
    }
  } else {
    console.warn(`[PAYPAL WEBHOOK] Supabase not available — skipping idempotency check for ${eventId}`);
  }

  // Best-effort observability: stamp last_webhook_at on the affected profile once
  // the user is known. Column added by migration 20260803000005.
  let userIdForWebhook: string | null = null;

  try {
    switch (eventType) {
      // CREATED fires before payment approval — never upgrade tier here.
      // Record the intent in the ledger (SUB_CREATED) so history is complete.
      case 'BILLING.SUBSCRIPTION.CREATED':
        console.log(`[PAYPAL WEBHOOK] Subscription ${event.resource.id} created (awaiting approval). No tier change.`);
        if (event.resource.custom_id) {
          userIdForWebhook = event.resource.custom_id;
        }
        if (supabase && event.resource.custom_id) {
          await applyTransition({
            userId: event.resource.custom_id,
            event: 'SUB_CREATED',
            origin: 'webhook',
            fromTier: null,
            toTier: null,
            paypalSubscriptionId: event.resource.id,
            paypalStatus: event.resource.status ?? null,
            webhookId: eventId,
            metadata: { planId: event.resource.plan_id ?? null },
          }, supabase);
        }
        break;

      case 'BILLING.SUBSCRIPTION.ACTIVATED': {
        const subscriptionId = event.resource.id;
        const userId = event.resource.custom_id;
        const planId = event.resource.plan_id;
        const subscriptionStart = event.resource.start_time;
        const subscriptionEnd = event.resource.billing_info?.next_billing_time;

        if (!userId) {
          console.error(`[PAYPAL WEBHOOK] Missing custom_id (user ID) in subscription ${subscriptionId}`);
          return NextResponse.json({ error: 'Missing custom_id' }, { status: 400 });
        }
        userIdForWebhook = userId;

        const tier = getPayPalTier(planId);
        if (!tier) {
          console.error(`[SECURITY] Unknown plan_id '${planId}' in subscription ${subscriptionId}. Rejecting.`);
          return NextResponse.json({ error: 'Unknown plan' }, { status: 400 });
        }

        const result = await applyTransition({
          userId,
          event: 'SUB_ACTIVATED',
          origin: 'webhook',
          fromTier: supabase ? await getTier(userId, supabase) : null,
          toTier: tier,
          paypalSubscriptionId: subscriptionId,
          paypalStatus: event.resource.status ?? 'ACTIVE',
          paypalResponseId: eventId,
          webhookId: eventId,
          subscriptionStart: subscriptionStart || new Date().toISOString(),
          subscriptionEnd: subscriptionEnd || null,
          mirrorUpsert: true,
          auditAction: 'WEBHOOK_PROCESSED',
          auditResourceType: 'PAYPAL_EVENT',
          auditResourceId: eventId,
          metadata: { eventType, planId, tier },
        }, supabase);

        if (!result.success) {
          throw new Error(result.error ?? 'applyTransition failed');
        }

        break;
      }

      case 'BILLING.SUBSCRIPTION.CANCELLED':
      case 'BILLING.SUBSCRIPTION.SUSPENDED':
      case 'BILLING.SUBSCRIPTION.EXPIRED': {
        const subscriptionId = event.resource.id;

        // Resolve the profile to downgrade. Supabase is the authority; when it is
        // unavailable (local-only mode) or the subscription only exists locally
        // (legacy PayPal user who never completed activation), fall back to the
        // local mirror so the downgrade still flows through applyTransition().
        let currentProfile: { id: string; tier: string | null; paypal_subscription_id: string | null } | null = null;

        if (supabase) {
          const { data } = await supabase
            .from('profiles')
            .select('id, tier, paypal_subscription_id')
            .eq('paypal_subscription_id', subscriptionId)
            .single();
          currentProfile = data ?? null;
        }

        // Guard: skip downgrade if current tier is already FREE (race condition:
        // CANCELLED arriving before ACTIVATED)
        if (currentProfile && (currentProfile.tier === 'FREE' || currentProfile.paypal_subscription_id !== subscriptionId)) {
          console.log(`[PAYPAL WEBHOOK] Skipping ${eventType} for ${subscriptionId} — already FREE or subscription mismatch`);
          break;
        }

        if (!currentProfile) {
          try {
            const db = getDb();
            const local = db.prepare('SELECT id, tier, paypal_subscription_id FROM profiles WHERE paypal_subscription_id = ?').get(subscriptionId) as
              | { id: string; tier: string | null; paypal_subscription_id: string | null }
              | undefined;
            if (local && local.tier !== 'FREE') currentProfile = local;
          } catch {
            // local store unavailable — nothing to downgrade locally
          }
        }

        if (currentProfile) {
          userIdForWebhook = currentProfile.id;
          const result = await applyTransition({
            userId: currentProfile.id,
            event: 'DOWNGRADE',
            origin: 'webhook',
            fromTier: currentProfile.tier ?? null,
            toTier: 'FREE',
            clearPaypalSubscriptionId: true,
            paypalSubscriptionId: subscriptionId,
            paypalStatus: event.resource.status ?? eventType,
            webhookId: eventId,
            auditAction: 'WEBHOOK_PROCESSED',
            auditResourceType: 'PAYPAL_EVENT',
            auditResourceId: eventId,
            metadata: { eventType, subscriptionId },
            alert: { severity: 'warning', title: 'Subscription cancelled', message: `Subscription ${subscriptionId} is ${eventType.replace('BILLING.SUBSCRIPTION.', '')} — user downgraded to FREE` },
          }, supabase);

          if (!result.success) throw new Error(result.error ?? 'applyTransition failed');
        }

        break;
      }

      case 'PAYMENT.SALE.COMPLETED': {
        const customId = event.resource.custom;
        const billingAgreementId = event.resource.billing_agreement_id;
        const nextBillingTime = event.resource.next_billing_time || event.resource.billing_info?.next_billing_time;

        if (customId) userIdForWebhook = customId;

        if (customId && supabase) {
          // Extend subscription_end when a recurring payment completes
          const extendsEnd = !!(billingAgreementId && nextBillingTime);
          const currentTier = await getTier(customId, supabase);

          const result = await applyTransition({
            userId: customId,
            event: 'RENEWAL',
            origin: 'webhook',
            fromTier: currentTier,
            toTier: currentTier,
            paypalSubscriptionId: billingAgreementId ?? null,
            paypalStatus: event.resource.status ?? null,
            paypalResponseId: eventId,
            webhookId: eventId,
            subscriptionStart: extendsEnd ? new Date().toISOString() : undefined,
            subscriptionEnd: extendsEnd ? nextBillingTime : undefined,
            auditAction: 'WEBHOOK_PROCESSED',
            auditResourceType: 'PAYPAL_EVENT',
            auditResourceId: eventId,
            metadata: { eventType },
          }, supabase);

          if (!result.success) throw new Error(result.error ?? 'applyTransition failed');
        }
        break;
      }
    }

    if (supabase && userIdForWebhook) {
      try {
        await supabase
          .from('profiles')
          .update({ last_webhook_at: new Date().toISOString() })
          .eq('id', userIdForWebhook);
      } catch {
        // best-effort observability stamp
      }
    }

    if (supabase) {
      await finishWebhookEvent(supabase, eventId, true);
    }

    return NextResponse.json({ received: true });
  } catch (error) {
    // Return 500 so PayPal retries later.
    console.error('[PAYPAL WEBHOOK] Processing Error:', error);
    if (supabase) {
      await finishWebhookEvent(supabase, eventId, false);
    }
    sendAlert({ severity: 'error', title: 'PayPal webhook processing error', message: `Event ${eventId} failed during processing`, metadata: { eventType, error: error instanceof Error ? error.message : 'unknown' } });
    return NextResponse.json({ error: 'Internal Server Error' }, { status: 500 });
  }
}
