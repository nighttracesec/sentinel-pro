import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@/utils/supabase/server';

export async function GET(request: NextRequest) {
  const { searchParams, origin } = new URL(request.url);
  const code = searchParams.get('code');
  const next = searchParams.get('next') ?? '/dashboard';

  // Security: prevent open redirect — whitelist approach
  const ALLOWED_PATHS = ['/', '/dashboard', '/settings', '/dashboard/groups'];
  const inviteNext = /^\/invite\?token=[A-Za-z0-9_-]{40,64}$/.test(next);
  const target = ALLOWED_PATHS.includes(next) || inviteNext ? next : '/dashboard';

  if (code) {
    const supabase = await createClient();
    const { error } = await supabase.auth.exchangeCodeForSession(code);
    if (!error) {
      const { data: { user } } = await supabase.auth.getUser();
      const githubIdentity = user?.identities?.find((identity) => identity.provider === 'github');
      const identityData = githubIdentity?.identity_data as Record<string, unknown> | undefined;
      const stableId = String(identityData?.provider_id ?? identityData?.sub ?? githubIdentity?.id ?? '');
      if (user && /^\d{1,19}$/.test(stableId) && BigInt(stableId) <= BigInt('9223372036854775807')) {
        const { getSupabaseAdmin } = await import('@/lib/admin');
        const db = getSupabaseAdmin();
        await db.from('profiles').update({
          github_id: stableId,
          github_login: typeof identityData?.user_name === 'string' ? identityData.user_name.slice(0, 100) : null,
          github_avatar_url: typeof identityData?.avatar_url === 'string' && /^https:\/\/avatars\.githubusercontent\.com\//.test(identityData.avatar_url) ? identityData.avatar_url.slice(0, 1024) : null,
        }).eq('id', user.id);
      }
      return NextResponse.redirect(`${origin}${target}`);
    }
  }

  return NextResponse.redirect(`${origin}/auth/login?error=auth_code_exchange_failed`);
}
