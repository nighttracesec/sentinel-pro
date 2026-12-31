import { NextRequest, NextResponse } from 'next/server';
import { getSharedAccess, getCollaborators } from '@/lib/access-share';
import { getAuthUser } from '@/lib/plan-gate';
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

  const repo = await findOwnedRepoById(access.repo_id, user.subjectId);
  if (!repo) {
    return NextResponse.json({ error: 'Repository not found or not owned by you' }, { status: 403 });
  }

  const logs = getCollaborators(token);
  const twoMinutesAgo = Date.now() - 2 * 60 * 1000;

  const collaborators = logs.map((log) => ({
    id: log.id,
    guest_user_id: log.guest_user_id,
    guest_name: log.guest_name,
    guest_avatar: log.guest_avatar,
    isOnline: log.last_active_at ? new Date(log.last_active_at).getTime() > twoMinutesAgo : false,
    lastActiveAt: log.last_active_at,
    lastLoginAt: log.last_login_at,
    lockedUntil: log.locked_until,
    createdAt: log.created_at,
  }));

  return NextResponse.json(collaborators);
}
