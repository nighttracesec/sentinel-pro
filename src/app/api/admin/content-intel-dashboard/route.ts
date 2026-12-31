import { NextResponse } from 'next/server';
import { createClient as createSupabaseServer } from '@/utils/supabase/server';
import { isAdmin } from '@/lib/admin';
import { getIntelligenceDashboard } from '@/lib/scanner/content_intel_dashboard';

export const runtime = 'nodejs';

export async function GET(request: Request) {
  const supabase = await createSupabaseServer();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || !isAdmin(user.email, user.id, user.email_confirmed_at)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 403 });
  }

  const url = new URL(request.url);
  const rawWindow = parseInt(url.searchParams.get('windowDays') ?? '30', 10);
  const windowDays = Number.isFinite(rawWindow) ? Math.max(1, Math.min(rawWindow, 90)) : 30;

  return NextResponse.json(getIntelligenceDashboard(windowDays));
}
