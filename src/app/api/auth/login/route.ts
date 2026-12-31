import crypto from 'crypto';
import { NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';

export const dynamic = 'force-dynamic';

export async function GET(request: Request) {
  const requestedNext = new URL(request.url).searchParams.get('next') ?? '/dashboard';
  const validNext = requestedNext === '/' || requestedNext === '/dashboard' || requestedNext === '/settings' || requestedNext === '/dashboard/groups' || /^\/invite\?token=[A-Za-z0-9_-]{40,64}$/.test(requestedNext);
  const next = validNext ? requestedNext : '/dashboard';
  const supabase = await createSupabaseServer();
  const { data: { url } } = await supabase.auth.signInWithOAuth({
    provider: 'github',
    options: {
      redirectTo: `${(process.env.NEXT_PUBLIC_APP_URL || 'https://sentinel-psi-nine.vercel.app').trim()}/auth/callback?next=${encodeURIComponent(next)}`,
    },
  });

  if (!url) {
    return NextResponse.json({ error: 'Failed to initiate GitHub OAuth' }, { status: 500 });
  }

  return NextResponse.redirect(url);
}
