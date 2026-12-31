import { NextRequest, NextResponse } from 'next/server';
import { getSharedAccess, isAccessExpired } from '@/lib/access-share';
import { getDb } from '@/lib/local-db';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';
import { createAuditLog } from '@/lib/audit';
import { createClient } from '@/utils/supabase/server';

export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;

  const access = getSharedAccess(token);
  if (!access) {
    return NextResponse.json({ error: 'Shared access not found' }, { status: 404 });
  }

  if (isAccessExpired(access)) {
    return NextResponse.json({ error: 'Shared access has expired' }, { status: 403 });
  }

  const db = getDb();
  const repo = db.prepare('SELECT github_full_name FROM repositories WHERE id = ?').get(access.repo_id) as { github_full_name: string } | undefined;

  return NextResponse.json({
    repo: { github_full_name: repo?.github_full_name ?? null },
    owner: 'hidden',
    requiresPassword: true,
  });
}

export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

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
    const db = getDb();
    const txn = db.transaction(() => {
      db.prepare('DELETE FROM shared_access_logs WHERE access_id = ?').run(token);
      db.prepare('UPDATE shared_access SET is_active = 0 WHERE id = ?').run(token);
    });
    txn();

    try {
      const supabase = await createClient();
      await createAuditLog(supabase, {
        user_id: user.subjectId,
        action: 'ACCESS_SHARE_REVOKED',
        resource_type: 'AUTH',
        resource_id: token,
        metadata: { repoId: access.repo_id },
        ip_address: request.headers.get('x-vercel-forwarded-for') || request.headers.get('x-real-ip') || 'unknown',
        user_agent: request.headers.get('user-agent') || 'unknown',
      });
    } catch {
      // Audit logging is best-effort
    }

    return NextResponse.json({ success: true });
  } catch (error: unknown) {
    console.error('[ACCESS TOKEN] DELETE error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
