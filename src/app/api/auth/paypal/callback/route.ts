import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/local-db';
import { createPayPalSession } from '@/lib/session';
import { fetchWithTimeout, getPayPalApiUrl } from '@/lib/http';

const CLIENT_ID = process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID;
const CLIENT_SECRET = process.env.PAYPAL_CLIENT_SECRET;
const APP_URL = (process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app').trim();

const ALLOWED_URLS = [
  'https://sentinel-psi-nine.vercel.app',
  'http://localhost:3000',
  'http://localhost:3001'
];


export async function GET(req: NextRequest) {
  if (!CLIENT_ID || !CLIENT_SECRET) {
    console.error('[SECURITY] PayPal credentials not configured');
    return NextResponse.json({ error: 'Server configuration error' }, { status: 500 });
  }
  if (!ALLOWED_URLS.includes(APP_URL)) {
    console.error('[SECURITY] Invalid NEXT_PUBLIC_APP_URL configured:', APP_URL);
    return NextResponse.json({ error: 'Server configuration error' }, { status: 500 });
  }

  const { searchParams } = new URL(req.url);
  const code = searchParams.get('code');
  const error = searchParams.get('error');
  const state = searchParams.get('state');

  if (error || !code) {
    return NextResponse.redirect(`${APP_URL.replace(/\/$/, '')}/?error=paypal_auth_failed`);
  }

  const storedState = req.cookies.get('paypal_oauth_state')?.value;
  if (!state || state !== storedState) {
    console.error('[SECURITY] CSRF state parameter mismatch in PayPal OAuth callback.');
    return NextResponse.redirect(`${APP_URL.replace(/\/$/, '')}/?error=csrf_failed`);
  }

  try {
    const auth = Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString('base64');
    const tokenRes = await fetchWithTimeout(`${getPayPalApiUrl()}/v1/oauth2/token`, {
      method: 'POST',
      headers: {
        Authorization: `Basic ${auth}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: `${APP_URL.replace(/\/$/, '')}/api/auth/paypal/callback`,
      }),
      timeout: 10000,
    });

    const tokenData = await tokenRes.json();
    if (!tokenRes.ok) {
      console.error('[PAYPAL AUTH] Token exchange failed:', tokenData);
      return NextResponse.redirect(`${APP_URL.replace(/\/$/, '')}/?error=paypal_token_failed`);
    }

    const userRes = await fetchWithTimeout(`${getPayPalApiUrl()}/v1/identity/openidconnect/userinfo?schema=openid`, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
      timeout: 10000,
    });

    const userData = await userRes.json();
    if (!userRes.ok) {
      console.error('[PAYPAL AUTH] User info failed:', userData);
      return NextResponse.redirect(`${APP_URL.replace(/\/$/, '')}/?error=paypal_userinfo_failed`);
    }

    const userId = userData.user_id || userData.email;
    if (!userId) {
      console.error('[PAYPAL AUTH] PayPal returned no user_id or email');
      return NextResponse.redirect(`${APP_URL.replace(/\/$/, '')}/?error=paypal_auth_failed`);
    }
    const session = createPayPalSession({
      userId,
      email: userData.email || '',
      name: userData.name || userData.given_name || userId,
      provider: 'PAYPAL',
    });

    try {
      const db = getDb();
      db.prepare(`
        INSERT INTO profiles (id, tier, created_at, updated_at)
        VALUES (?, 'FREE', datetime('now'), datetime('now'))
        ON CONFLICT(id) DO NOTHING
      `).run(userId);
    } catch {}

    const response = NextResponse.redirect(`${APP_URL.replace(/\/$/, '')}/dashboard`);
    
    // Clear state cookie and set encrypted session cookie with __Host- prefix in production
    response.cookies.delete('paypal_oauth_state');
    
    const isProd = process.env.NODE_ENV === 'production';
    const cookieName = isProd ? '__Host-paypal_session' : 'paypal_session';
    
    response.cookies.set(cookieName, session, {
      httpOnly: true,
      secure: isProd,
      sameSite: 'strict',
      path: '/',
      maxAge: 60 * 60 * 24 * 7,
    });

    return response;
  } catch (err) {
    console.error('[PAYPAL AUTH] Callback error:', err);
    return NextResponse.redirect(`${APP_URL.replace(/\/$/, '')}/?error=paypal_callback_error`);
  }
}
