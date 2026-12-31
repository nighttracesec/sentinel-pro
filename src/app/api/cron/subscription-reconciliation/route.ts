import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { sendAlert } from '@/lib/notifier';
import { fetchWithTimeout, getPayPalApiUrl } from '@/lib/http';
import { applyTransition, KEEP_STATUSES } from '@/lib/billing/service';
import { acquireCronLock, releaseCronLock } from '@/lib/billing/cron-lock';
import { timingSafeBearerCompare } from '@/lib/cron-auth';

function getSupabaseAdmin() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error('Missing Supabase admin credentials');
  return createClient(url, key);
}

async function getPayPalAccessToken(): Promise<string> {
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
  if (!res.ok) throw new Error('Failed to get PayPal token');
  const data = await res.json();
  return data.access_token;
}

async function getPayPalSubscriptionStatus(subscriptionId: string): Promise<string | null> {
  const token = await getPayPalAccessToken();
  const res = await fetchWithTimeout(
    `${getPayPalApiUrl()}/v1/billing/subscriptions/${subscriptionId}`,
    {
      headers: { Authorization: `Bearer ${token}` },
      timeout: 10000,
    },
  );
  if (!res.ok) return null;
  const data = await res.json();
  return typeof data?.status === 'string' ? data.status : null;
}

async function downgradeUser(
  admin: ReturnType<typeof getSupabaseAdmin>,
  profile: { id: string; tier: string; scheduled_tier: string | null; paypal_subscription_id: string | null },
  reason: string,
): Promise<boolean> {
  const result = await applyTransition({
    userId: profile.id,
    event: 'DOWNGRADE',
    origin: 'cron',
    fromTier: profile.tier,
    toTier: 'FREE',
    clearScheduledTier: true,
    reason,
    paypalSubscriptionId: profile.paypal_subscription_id,
    metadata: { userId: profile.id },
    auditAction: 'RECON_DOWNGRADE',
    auditResourceType: 'BILLING',
    alert: {
      severity: 'warning',
      title: 'Subscription reconciliation: downgraded user',
      message: `User ${profile.id.substring(0, 8)}... downgraded to FREE (${reason})`,
    },
  }, admin);

  return result.success;
}

export async function GET(request: NextRequest) {
  const expectedToken = process.env.CRON_SECRET;
  if (!expectedToken) {
    console.error('[RECON] CRON_SECRET not configured — rejecting all requests');
    return NextResponse.json({ error: 'Server configuration error' }, { status: 500 });
  }
  const authHeader = request.headers.get('authorization');
  if (!timingSafeBearerCompare(authHeader, expectedToken)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const admin = getSupabaseAdmin();

  // Mutual exclusion: overlapping runs must not double-apply DOWNGRADE.
  const lock = await acquireCronLock(admin, 'subscription-reconciliation');
  if (!lock) {
    console.warn('[RECON] Another reconciliation run is in progress — skipping this execution.');
    return NextResponse.json({ success: true, skipped: 'already-running' });
  }

  try {
    const errors: string[] = [];
    let downgraded = 0;
    let verifiedHealthy = 0;
    let unchecked = 0;

    const { data: profiles, error: fetchError } = await admin
      .from('profiles')
      .select('id, tier, scheduled_tier, subscription_end, paypal_subscription_id')
      .neq('tier', 'FREE');

    if (fetchError) {
      errors.push('Failed to fetch paid profiles');
      sendAlert({ severity: 'error', title: 'Reconciliation: fetch failed', message: `Could not fetch paid profiles`, metadata: { error: fetchError.message } });
      return NextResponse.json({ success: false, downgraded, verifiedHealthy, unchecked, errors }, { status: 500 });
    }

    const now = Date.now();
    const reconciledIds: string[] = [];

    for (const profile of (profiles || [])) {
      const { id, tier, scheduled_tier, subscription_end, paypal_subscription_id } = profile as {
        id: string;
        tier: string;
        scheduled_tier: string | null;
        subscription_end: string | null;
        paypal_subscription_id: string | null;
      };

      try {
        // 1. Paid tier with a tracked PayPal subscription → verify the REAL status
        //    first. This must run before any scheduled_tier/subscription_end logic,
        //    otherwise a lapsed tracked expiry would wrongly downgrade a user whose
        //    PayPal subscription is still ACTIVE.
        if (paypal_subscription_id) {
          let status: string | null = null;
          try {
            status = await getPayPalSubscriptionStatus(paypal_subscription_id);
          } catch (e) {
            console.error(`[RECON] PayPal status check failed for ${id}:`, e);
            errors.push(`PayPal check failed for user ${id.substring(0, 8)}...`);
            unchecked++;
            continue;
          }

          if (status === null) {
            errors.push(`PayPal status unknown for user ${id.substring(0, 8)}...`);
            unchecked++;
            continue;
          }

          if (KEEP_STATUSES.has(status)) {
            verifiedHealthy++;
            reconciledIds.push(id);
            continue;
          }

          // SUSPENDED / CANCELLED / EXPIRED (or unknown non-keep state)
          const applied = await downgradeUser(admin, { id, tier, scheduled_tier, paypal_subscription_id }, `PayPal subscription status: ${status}`);
          if (applied) {
            downgraded++;
            reconciledIds.push(id);
          } else {
            errors.push(`Downgrade failed for user ${id.substring(0, 8)}...`);
          }
          continue;
        }

        // 2. If a scheduled downgrade exists and the period lapsed, apply it.
        if (scheduled_tier) {
          if (subscription_end && new Date(subscription_end).getTime() < now) {
            const applied = await downgradeUser(admin, { id, tier, scheduled_tier, paypal_subscription_id }, 'scheduled downgrade applied after subscription_end');
            if (applied) {
              downgraded++;
              reconciledIds.push(id);
            } else {
              errors.push(`Downgrade failed for user ${id.substring(0, 8)}...`);
            }
          } else {
            verifiedHealthy++;
            reconciledIds.push(id);
          }
          continue; // scheduled downgrade pending — handled by the downgrades cron
        }

        // 3. No tracked subscription: only downgrade when we have a concrete expiry that
        //    already lapsed. Manual/admin grants without subscription_end are left alone.
        if (subscription_end && new Date(subscription_end).getTime() < now) {
          const applied = await downgradeUser(admin, { id, tier, scheduled_tier, paypal_subscription_id }, 'subscription_end expired and no renewal source');
          if (applied) {
            downgraded++;
            reconciledIds.push(id);
          } else {
            errors.push(`Downgrade failed for user ${id.substring(0, 8)}...`);
          }
        } else {
          verifiedHealthy++;
          reconciledIds.push(id);
        }
      } catch (e) {
        console.error(`[RECON] Reconciliation failed for ${id}:`, e);
        errors.push(`Reconciliation failed for user ${id.substring(0, 8)}...`);
        // Not stamped -> re-examined on the next run.
      }
    }

    // Observability: mark every profile that passed through this sweep.
    if (reconciledIds.length > 0) {
      try {
        await admin
          .from('profiles')
          .update({ last_reconciled_at: new Date().toISOString() })
          .in('id', reconciledIds);
      } catch (e) {
        console.error('[RECON] last_reconciled_at stamp failed:', e);
      }
    }

    return NextResponse.json({ success: errors.length === 0, downgraded, verifiedHealthy, unchecked, errors });
  } finally {
    await releaseCronLock(admin, 'subscription-reconciliation', lock);
  }
}
