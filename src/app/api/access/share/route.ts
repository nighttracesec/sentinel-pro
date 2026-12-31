import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/local-db';
import { csrfGuard } from '@/lib/csrf';
import { getAuthUser, getLocalUserPlan } from '@/lib/plan-gate';
import { hashAccessPassword, getDurationMs, randomId } from '@/lib/access-share';
import { createAuditLog } from '@/lib/audit';
import { createClient } from '@/utils/supabase/server';
import { getCapabilities } from '@/utils/planFeatures';
import { findOwnedRepoById } from '@/lib/db/stores/repositories-store';

const VALID_DURATIONS = ['1d', '1w', '1m', '6m', '1y', 'unlimited'] as const;

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  let body: { repoId?: string; duration?: string; password?: string };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const { repoId, duration, password } = body;

  if (!repoId || typeof repoId !== 'string') {
    return NextResponse.json({ error: 'repoId is required' }, { status: 400 });
  }

  if (!password || typeof password !== 'string' || password.length < 4) {
    return NextResponse.json({ error: 'Password must be at least 4 characters' }, { status: 400 });
  }

  if (!duration || !VALID_DURATIONS.includes(duration as typeof VALID_DURATIONS[number])) {
    return NextResponse.json({ error: 'Invalid duration. Must be one of: 1d, 1w, 1m, 6m, 1y, unlimited' }, { status: 400 });
  }

  try {
    const db = getDb();

    const repo = await findOwnedRepoById(repoId, user.subjectId);
    if (!repo) {
      return NextResponse.json({ error: 'Repository not found or not owned by you' }, { status: 403 });
    }

    const plan = await getLocalUserPlan(user.subjectId);
    const caps = getCapabilities(plan);

    if (!plan || caps.MAX_COLLABORATORS <= 0) {
      return NextResponse.json({ error: 'Active subscription required to share access.' }, { status: 403 });
    }

    const activeCount = (db.prepare('SELECT COUNT(*) as count FROM shared_access WHERE repo_id = ? AND owner_id = ? AND is_active = 1').get(repoId, user.subjectId) as { count: number }).count;
    if (activeCount >= caps.MAX_COLLABORATORS) {
      return NextResponse.json({ error: 'Collaborator limit reached. Upgrade your plan to add more collaborators.' }, { status: 403 });
    }

    const { hash, salt } = hashAccessPassword(password);

    let finalDuration = duration;
    if (finalDuration !== 'unlimited' && caps.MAX_SHARE_DURATION_MS > 0) {
      const requestedMs = getDurationMs(finalDuration);
      if (requestedMs && requestedMs > caps.MAX_SHARE_DURATION_MS) {
        const maxDurationKey = Object.entries({ '1d': 86_400_000, '1w': 604_800_000, '1m': 2_592_000_000, '6m': 15_552_000_000, '1y': 31_536_000_000 }).find(([, ms]) => ms <= caps.MAX_SHARE_DURATION_MS)?.[0] || '1d';
        finalDuration = maxDurationKey;
      }
    }

    if (caps.MAX_SHARE_DURATION_MS <= 0) {
      return NextResponse.json({ error: 'Your plan does not support sharing access.' }, { status: 403 });
    }

    const id = randomId();
    const expires_at = finalDuration !== 'unlimited' ? new Date(Date.now() + getDurationMs(finalDuration)!).toISOString() : null;

    db.prepare('INSERT INTO shared_access (id, repo_id, owner_id, password_hash, password_salt, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, datetime(\'now\'))')
      .run(id, repoId, user.subjectId, hash, salt, expires_at);

    try {
      const supabase = await createClient();
      await createAuditLog(supabase, {
        user_id: user.subjectId,
        action: 'ACCESS_SHARE_CREATED',
        resource_type: 'AUTH',
        resource_id: id,
        metadata: { repoId, repoName: repo.github_full_name, duration, expires_at },
        ip_address: request.headers.get('x-vercel-forwarded-for') || request.headers.get('x-real-ip') || 'unknown',
        user_agent: request.headers.get('user-agent') || 'unknown',
      });
    } catch {
      // Audit logging is best-effort
    }

    return NextResponse.json({ success: true, token: id, url: `/guest/${id}` });
  } catch (error: unknown) {
    console.error('[ACCESS SHARE] POST error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
