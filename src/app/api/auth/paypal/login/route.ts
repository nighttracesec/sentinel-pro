import { NextResponse } from 'next/server';
import crypto from 'crypto';

const CLIENT_ID = process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID || '';
const APP_URL = (process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app').trim();

const PAYPAL_WEB = CLIENT_ID?.includes('sb')
  ? 'https://www.sandbox.paypal.com'
  : 'https://www.paypal.com';

export async function GET() {
  if (!CLIENT_ID) {
    return NextResponse.redirect(`${APP_URL.replace(/\/$/, '')}/?error=paypal_not_configured`);
  }

  const state = crypto.randomBytes(16).toString('hex');
  
  const params = new URLSearchParams({
    client_id: CLIENT_ID,
    response_type: 'code',
    scope: 'openid email profile',
    redirect_uri: `${APP_URL.replace(/\/$/, '')}/api/auth/paypal/callback`,
    state: state,
  });

  const response = NextResponse.redirect(`${PAYPAL_WEB}/signin/authorize?${params}`);
  response.cookies.set('paypal_oauth_state', state, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/',
    maxAge: 60 * 10, // 10 minutes
  });

  return response;
}
