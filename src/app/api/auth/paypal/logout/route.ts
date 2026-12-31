/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { NextRequest, NextResponse } from 'next/server';

export async function GET(request: NextRequest) {
  const isProd = process.env.NODE_ENV === 'production';
  const cookieName = isProd ? '__Host-paypal_session' : 'paypal_session';
  const response = NextResponse.redirect(process.env.NEXT_PUBLIC_APP_URL || '/');
  response.cookies.set(cookieName, '', { httpOnly: true, secure: isProd, sameSite: 'strict', path: '/', maxAge: 0 });
  return response;
}
