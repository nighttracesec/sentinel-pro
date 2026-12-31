import { NextRequest, NextResponse } from 'next/server';
import { getSharedAccess } from '@/lib/access-share';
import { getAuthUser } from '@/lib/plan-gate';
import { getDb } from '@/lib/local-db';
import { findOwnedRepoById } from '@/lib/db/stores/repositories-store';

export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;

  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  const access = getSharedAccess(token);
  if (!access) {
    return NextResponse.json({ error: 'Shared access not found' }, { status: 404 });
  }

  if (access.owner_id !== user.subjectId) {
    return NextResponse.json({ error: 'Forbidden: not the repo owner' }, { status: 403 });
  }

  try {
    const repo = await findOwnedRepoById(access.repo_id, user.subjectId);
    if (!repo) {
      return NextResponse.json({ error: 'Repository not found or not owned by you' }, { status: 403 });
    }

    const db = getDb();
    const logs = db.prepare('SELECT * FROM shared_access_logs WHERE access_id = ? ORDER BY last_login_at DESC').all(token) as Array<{
      id: string;
      guest_user_id: string;
      guest_name: string | null;
      guest_avatar: string | null;
      ip_address: string | null;
      last_active_at: string | null;
      last_login_at: string;
      last_action: string;
      last_action_at: string | null;
      total_views: number;
      failed_attempts: number;
      locked_until: string | null;
      is_online: number;
    }>;

    const twoMinutesAgo = Date.now() - 2 * 60 * 1000;

    const activity = logs.map((log) => ({
      guestUserId: log.guest_user_id,
      guestName: log.guest_name,
      lastAction: log.last_action || null,
      lastActionAt: log.last_action_at || null,
      totalViews: log.total_views,
      lastLoginAt: log.last_login_at,
      isOnline: log.last_active_at ? new Date(log.last_active_at).getTime() > twoMinutesAgo : false,
      ipAddress: log.ip_address,
      failedAttempts: log.failed_attempts,
      lockedUntil: log.locked_until,
    }));

    return NextResponse.json(activity);
  } catch (error: unknown) {
    console.error('[ACCESS ACTIVITY] GET error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
