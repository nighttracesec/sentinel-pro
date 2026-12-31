import { NextResponse } from 'next/server';
import { getPayPalSession } from '@/lib/session';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin } from '@/lib/admin';

export async function GET() {
  // 1. Check Supabase Auth (web users logged in via GitHub on the SaaS)
  try {
    const supabase = await createSupabaseServer();
    const { data: { user } } = await supabase.auth.getUser();
    if (user) {
      return NextResponse.json({
        authenticated: true,
        username: user.id,
        email: user.email,
        name: user.user_metadata?.full_name || user.user_metadata?.name || user.email,
        provider: 'SUPABASE',
        isAdmin: isAdmin(user.email, user.id, user.email_confirmed_at),
      });
    }
  } catch {
    // Supabase not available — continue to fallbacks
  }

  // 2. Check PayPal OAuth session (legacy web auth)
  const paypalSession = await getPayPalSession();
  if (paypalSession) {
    return NextResponse.json({
      authenticated: true,
      username: paypalSession.userId,
      email: paypalSession.email,
      name: paypalSession.name,
      provider: 'PAYPAL',
    });
  }

  return NextResponse.json({ authenticated: false });
}
