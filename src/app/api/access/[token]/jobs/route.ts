import { NextRequest, NextResponse } from 'next/server';
import { getSharedAccess, isAccessExpired, parseGuestToken } from '@/lib/access-share';
import { getDb } from '@/lib/local-db';
import { listScanJobsByRepoHash } from '@/lib/db/stores/scan-jobs-store';

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;

  const access = getSharedAccess(token);
  if (!access) {
    return NextResponse.json({ error: 'Shared access not found' }, { status: 404 });
  }

  if (isAccessExpired(access)) {
    return NextResponse.json({ error: 'Access expired' }, { status: 403 });
  }

  const guestCookie = request.cookies.get('guest_token')?.value || request.cookies.get('__Host-guest_token')?.value;
  if (!guestCookie) {
    return NextResponse.json({ error: 'Guest token required' }, { status: 401 });
  }

  const parsed = parseGuestToken(guestCookie);
  if (!parsed || parsed.accessId !== token) {
    return NextResponse.json({ error: 'Invalid guest token' }, { status: 403 });
  }

  try {
    const db = getDb();

    const jobs = await listScanJobsByRepoHash(parsed.repoId, 10, access.owner_id);

    db.prepare('UPDATE shared_access_logs SET last_action = \'view_jobs\', last_action_at = datetime(\'now\'), total_views = total_views + 1 WHERE access_id = ? AND guest_user_id = ?')
      .run(token, parsed.guestUserId);

    return NextResponse.json({ jobs });
  } catch (error: unknown) {
    console.error('[ACCESS JOBS] GET error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
