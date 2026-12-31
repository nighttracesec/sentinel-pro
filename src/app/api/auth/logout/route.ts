import { NextRequest, NextResponse } from 'next/server';
import { execSync } from 'child_process';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required' }, { status: 401 });
  }

  // Clear Supabase auth session
  try {
    const supabase = await createSupabaseServer();
    await supabase.auth.signOut();
  } catch {
    // Supabase may not be available — continue
  }

  // Clear PayPal session cookie
  const response = NextResponse.json({ success: true });
  const isProd = process.env.NODE_ENV === 'production';
  const cookieName = isProd ? '__Host-paypal_session' : 'paypal_session';
  response.cookies.set(cookieName, '', { httpOnly: true, secure: isProd, sameSite: 'strict', path: '/', maxAge: 0 });

  // Clear GitHub CLI auth (desktop/CLI context)
  try {
    execSync('gh auth logout', { encoding: 'utf-8', timeout: 15000, stdio: 'pipe' });
  } catch {
    // gh may not be configured — non-fatal
  }

  return response;
}
