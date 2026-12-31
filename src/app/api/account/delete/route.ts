import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { getSupabaseAdmin, isAdmin } from '@/lib/admin';
import { fetchWithTimeout } from '@/lib/http';
import { sendAlert } from '@/lib/notifier';
import { createAuditLog } from '@/lib/audit';
import { csrfGuard } from '@/lib/csrf';
import { getDb } from '@/lib/local-db';
import { getPayPalSession } from '@/lib/session';
import type { PayPalSession } from '@/lib/session';

function cleanupUserData(userId: string): void {
  try {
    const db = getDb();
    db.transaction(() => {
      db.prepare('DELETE FROM shared_access_logs WHERE access_id IN (SELECT id FROM shared_access WHERE owner_id = ?)').run(userId);
      db.prepare('DELETE FROM shared_access WHERE owner_id = ?').run(userId);
      db.prepare('DELETE FROM finding_feedback WHERE owner_id = ?').run(userId);
      db.prepare('UPDATE profiles SET scheduled_tier = NULL, paypal_subscription_id = NULL WHERE id = ?').run(userId);
    })();
  } catch {}
}

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();

  let paypalUser: PayPalSession | null = null;
  if (!user) {
    paypalUser = await getPayPalSession();
  }

  if (!user && !paypalUser) {
    return NextResponse.json({ error: 'Authentication required' }, { status: 401 });
  }

  const userId = user?.id || paypalUser!.userId;
  const userEmail = user?.email || paypalUser!.email;

  if (user) {
    try {
      const { confirmationEmail } = await request.json();
      if (!confirmationEmail || confirmationEmail.toLowerCase() !== user.email!.toLowerCase()) {
        return NextResponse.json({ error: 'Email confirmation required. Send {"confirmationEmail": "your@email.com"} to confirm deletion.' }, { status: 400 });
      }
    } catch {
      return NextResponse.json({ error: 'Email confirmation required. Include {"confirmationEmail": "your@email.com"} in the request body.' }, { status: 400 });
    }
  }

  const admin = getSupabaseAdmin();

  if (isAdmin(userEmail, userId, user?.email_confirmed_at)) {
    return NextResponse.json({ error: 'Admin accounts must be deleted via /api/admin/users/[id] DELETE' }, { status: 403 });
  }

  let paypalSubscriptionId: string | null = null;
  if (user) {
    const { data: profile } = await admin
      .from('profiles')
      .select('paypal_subscription_id')
      .eq('id', user.id)
      .single();
    paypalSubscriptionId = profile?.paypal_subscription_id || null;
  } else {
    try {
      const db = getDb();
      const row = db.prepare('SELECT paypal_subscription_id FROM profiles WHERE id = ?').get(userId) as { paypal_subscription_id: string | null } | undefined;
      paypalSubscriptionId = row?.paypal_subscription_id || null;
    } catch {}
  }

  let orphanedSubscription = false;
  if (paypalSubscriptionId) {
    try {
      const auth = Buffer.from(`${process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID}:${process.env.PAYPAL_CLIENT_SECRET}`).toString('base64');
      const apiUrl = process.env.PAYPAL_API_URL || 'https://api-m.paypal.com';
      const tokenRes = await fetchWithTimeout(`${apiUrl}/v1/oauth2/token`, {
        method: 'POST',
        headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'grant_type=client_credentials',
        timeout: 10000,
      });
      const { access_token } = await tokenRes.json();
      await fetchWithTimeout(`${apiUrl}/v1/billing/subscriptions/${paypalSubscriptionId}/cancel`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${access_token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Account deleted by user' }),
        timeout: 10000,
      });
    } catch (e) {
      orphanedSubscription = true;
      console.error('[DELETE-ACCOUNT] Failed to cancel PayPal subscription:', e);
      sendAlert({ severity: 'warning', title: 'Orphaned PayPal subscription', message: `User ${userEmail} (${userId}) deleted account but PayPal subscription ${paypalSubscriptionId} could not be cancelled.`, metadata: { userId, email: userEmail, subscriptionId: paypalSubscriptionId } });
    }
  }

  if (user) {
    const userIdForSupabase = user.id;
    const { error: deleteError } = await admin.auth.admin.deleteUser(userIdForSupabase);
    if (deleteError) {
      console.error('[DELETE-ACCOUNT] Supabase deletion error:', deleteError);
      return NextResponse.json({ error: 'Failed to delete account' }, { status: 500 });
    }
  }

  cleanupUserData(userId);
  try {
    const db = getDb();
    db.prepare('DELETE FROM scan_jobs WHERE user_id = ?').run(userId);
    db.prepare('DELETE FROM repositories WHERE owner_id = ?').run(userId);
    db.prepare('DELETE FROM profiles WHERE id = ?').run(userId);
  } catch (dbErr) {
    console.error('[DELETE-ACCOUNT] Local SQLite cleanup failed:', dbErr);
    sendAlert({ severity: 'warning', title: 'SQLite cleanup failed after account deletion', message: `User ${userId} deleted but local SQLite cleanup failed`, metadata: { userId, error: dbErr instanceof Error ? dbErr.message : 'unknown' } });
  }

  await createAuditLog(admin, {
    user_id: userId,
    action: 'ACCOUNT_DELETED',
    resource_type: 'AUTH',
    resource_id: userId,
    metadata: { email: userEmail },
  });

  sendAlert({ severity: 'info', title: 'Account deleted', message: `User ${userEmail} (${userId}) deleted their account` });

  const responseMessage = orphanedSubscription
    ? 'Account deleted. Warning: your PayPal subscription could not be cancelled automatically. Please contact PayPal support or cancel via your PayPal dashboard.'
    : 'Account and all associated data permanently deleted.';

  const response = NextResponse.json({ success: true, message: responseMessage, orphanedSubscription });

  const isProd = process.env.NODE_ENV === 'production';
  response.cookies.set(isProd ? '__Host-paypal_session' : 'paypal_session', '', {
    httpOnly: true,
    secure: isProd,
    sameSite: 'strict',
    path: '/',
    maxAge: 0,
  });

  return response;
}
