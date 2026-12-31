import { NextRequest, NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin, getSupabaseAdmin } from '@/lib/admin';
import { PLAN_ORDER, type PlanId } from '@/utils/planFeatures';
import { createAuditLog } from '@/lib/audit';
import { fetchWithTimeout, getPayPalApiUrl } from '@/lib/http';
import { sendAlert } from '@/lib/notifier';
import { csrfGuard } from '@/lib/csrf';
import { applyTransition } from '@/lib/billing/service';

export async function PATCH(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || !isAdmin(user.email, user.id, user.email_confirmed_at)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 403 });
  }

  const { id } = await params;
  const body = await request.json();
  const { tier, confirmationEmail } = body;

  // Re-authentication: admin must confirm their email for sensitive operations
  if (!confirmationEmail || confirmationEmail.toLowerCase() !== user.email!.toLowerCase()) {
    return NextResponse.json({ error: 'Email confirmation required. Include {"confirmationEmail": "admin@email.com"} to confirm this action.' }, { status: 400 });
  }

  if (typeof tier !== 'string') {
    return NextResponse.json({ error: 'Invalid plan: must be a string' }, { status: 400 });
  }
  const normalizedTier = tier.toUpperCase().replace(' ', '_');
  if (!normalizedTier || !PLAN_ORDER.includes(normalizedTier as PlanId)) {
    return NextResponse.json({ error: 'Invalid plan' }, { status: 400 });
  }

  const admin = getSupabaseAdmin();

  // Fetch current tier before updating
  const { data: profile } = await admin
    .from('profiles')
    .select('tier')
    .eq('id', id)
    .single();

  const result = await applyTransition({
    userId: id,
    event: 'ADMIN_ADJUSTMENT',
    origin: 'admin',
    fromTier: profile?.tier ?? null,
    toTier: normalizedTier,
    actorUserId: user.id,
    actorIp: request.headers.get('x-vercel-forwarded-for') || request.headers.get('x-forwarded-for') || 'unknown',
    reason: `admin override by ${user.email}`,
    metadata: { changedBy: user.email },
    auditAction: 'ADMIN_TIER_CHANGE',
    auditResourceType: 'BILLING',
    alert: { severity: 'info', title: 'Admin tier change', message: `${user.email} changed ${id} from ${profile?.tier || 'UNKNOWN'} to ${normalizedTier}` },
  }, admin);

  if (!result.success) {
    console.error('[ADMIN] Profile update error:', result.error);
    return NextResponse.json({ error: 'Failed to update user tier' }, { status: 500 });
  }

  return NextResponse.json({ success: true, userId: id, tier: normalizedTier });
}

export async function DELETE(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || !isAdmin(user.email, user.id, user.email_confirmed_at)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 403 });
  }

  const { id } = await params;

  // Re-authentication: admin must confirm their email for sensitive operations
  try {
    const { confirmationEmail } = await request.json();
    if (!confirmationEmail || confirmationEmail.toLowerCase() !== user.email!.toLowerCase()) {
      return NextResponse.json({ error: 'Email confirmation required. Include {"confirmationEmail": "admin@email.com"} to confirm deletion.' }, { status: 400 });
    }
  } catch {
    return NextResponse.json({ error: 'Email confirmation required. Include {"confirmationEmail": "admin@email.com"} in the request body.' }, { status: 400 });
  }

  const admin = getSupabaseAdmin();

  // Cancel any active PayPal subscription first
  const { data: profile } = await admin
    .from('profiles')
    .select('paypal_subscription_id')
    .eq('id', id)
    .single();

  if (profile?.paypal_subscription_id) {
    try {
      const auth = Buffer.from(`${process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID}:${process.env.PAYPAL_CLIENT_SECRET}`).toString('base64');
      const apiUrl = getPayPalApiUrl();
      const tokenRes = await fetchWithTimeout(`${apiUrl}/v1/oauth2/token`, {
        method: 'POST',
        headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'grant_type=client_credentials',
        timeout: 10000,
      });
      const { access_token } = await tokenRes.json();
      await fetchWithTimeout(`${apiUrl}/v1/billing/subscriptions/${profile.paypal_subscription_id}/cancel`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${access_token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Account deleted by admin' }),
        timeout: 10000,
      });
    } catch (e) {
      console.error('[ADMIN] Failed to cancel PayPal subscription:', e);
    }
  }

  // Delete user from Supabase Auth — cascades to profiles, scan_jobs, repositories, audit_logs
  const { error: deleteError } = await admin.auth.admin.deleteUser(id);
  if (deleteError) {
    console.error('[ADMIN] User deletion error:', deleteError);
    return NextResponse.json({ error: 'Failed to delete user' }, { status: 500 });
  }

  await createAuditLog(admin, {
    user_id: user.id,
    action: 'ADMIN_USER_DELETED',
    resource_type: 'CONFIG',
    resource_id: id,
    metadata: { deleted_by: user.email },
    ip_address: request.headers.get('x-vercel-forwarded-for') || request.headers.get('x-forwarded-for') || 'unknown',
    user_agent: request.headers.get('user-agent') || 'unknown',
  });

  sendAlert({ severity: 'warning', title: 'Admin user deleted', message: `${user.email} deleted user ${id}` });

  return NextResponse.json({ success: true, deletedUserId: id });
}
