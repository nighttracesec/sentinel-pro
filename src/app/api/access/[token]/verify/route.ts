import { NextRequest, NextResponse } from 'next/server';
import { getSharedAccess, isAccessExpired, isGuestLocked, verifyAccessPassword, createGuestToken, randomId } from '@/lib/access-share';
import { getDb } from '@/lib/local-db';

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ token: string }> },
) {
  const { token } = await params;

  let body: { password?: string; guestUserId?: string; guestName?: string; guestAvatar?: string; ipAddress?: string };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const { password, guestUserId, guestName, guestAvatar, ipAddress } = body;

  if (!password || typeof password !== 'string') {
    return NextResponse.json({ error: 'Password is required' }, { status: 400 });
  }

  const access = getSharedAccess(token);
  if (!access) {
    return NextResponse.json({ error: 'Shared access not found' }, { status: 404 });
  }

  if (isAccessExpired(access)) {
    return NextResponse.json({ error: 'Access expired' }, { status: 403 });
  }

  if (!access.is_active) {
    return NextResponse.json({ error: 'Access revoked' }, { status: 403 });
  }

  const { locked, lockedUntil } = isGuestLocked(token);
  if (locked) {
    return NextResponse.json({ error: 'Too many attempts. Try again later.', lockedUntil }, { status: 429 });
  }

  const valid = verifyAccessPassword(password, access.password_hash, access.password_salt);
  const db = getDb();

  if (!valid) {
    const txn = db.transaction(() => {
      // Lockout is scoped to the ACCESS LINK, not to the client-supplied
      // guestUserId: rotating guestUserId per request (attacker-controlled)
      // must not reset the failure counter. A dedicated deterministic row
      // holds the counter/lock for this access token.
      const LOCKOUT_GUEST = '__lockout__';
      const lockId = `__lock__${token}`;

      // Best-effort guest display log (non-authoritative).
      if (guestUserId && guestUserId !== LOCKOUT_GUEST) {
        const guestRow = db.prepare('SELECT id FROM shared_access_logs WHERE access_id = ? AND guest_user_id = ?').get(token, guestUserId) as { id: string } | undefined;
        if (!guestRow) {
          db.prepare("INSERT INTO shared_access_logs (id, access_id, guest_user_id, guest_name, guest_avatar, ip_address, failed_attempts, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, datetime('now'))")
            .run(randomId(), token, guestUserId, guestName ?? null, guestAvatar ?? null, ipAddress ?? null);
        }
      }

      const lockRow = db.prepare('SELECT failed_attempts FROM shared_access_logs WHERE id = ?').get(lockId) as { failed_attempts: number } | undefined;
      const attempts = (lockRow?.failed_attempts ?? 0) + 1;

      if (attempts >= 3) {
        db.prepare(`
          INSERT INTO shared_access_logs (id, access_id, guest_user_id, failed_attempts, locked_until, created_at)
          VALUES (?, ?, ?, ?, datetime('now', '+6 hours'), datetime('now'))
          ON CONFLICT(id) DO UPDATE SET failed_attempts = excluded.failed_attempts, locked_until = excluded.locked_until
        `).run(lockId, token, LOCKOUT_GUEST, attempts);
      } else {
        db.prepare(`
          INSERT INTO shared_access_logs (id, access_id, guest_user_id, failed_attempts, locked_until, created_at)
          VALUES (?, ?, ?, ?, NULL, datetime('now'))
          ON CONFLICT(id) DO UPDATE SET failed_attempts = excluded.failed_attempts, locked_until = NULL
        `).run(lockId, token, LOCKOUT_GUEST, attempts);
      }

      return attempts;
    });

    const attempts = txn();
    const remaining = Math.max(0, 3 - attempts);
    return NextResponse.json({ error: 'Invalid password', remaining }, { status: 401 });
  }

  const txn = db.transaction(() => {
    // Clear any access-scoped lockout on success.
    db.prepare("UPDATE shared_access_logs SET failed_attempts = 0, locked_until = NULL WHERE id = ? AND guest_user_id = '__lockout__'")
      .run(`__lock__${token}`);

    if (guestUserId) {
      const existing = db.prepare('SELECT id FROM shared_access_logs WHERE access_id = ? AND guest_user_id = ?').get(token, guestUserId) as { id: string } | undefined;

      if (existing) {
        db.prepare('UPDATE shared_access_logs SET failed_attempts = 0, locked_until = NULL, guest_name = ?, guest_avatar = ?, ip_address = ?, last_login_at = datetime(\'now\'), last_active_at = datetime(\'now\'), last_action = \'view_repo\', last_action_at = datetime(\'now\'), total_views = total_views + 1 WHERE id = ?')
          .run(guestName ?? null, guestAvatar ?? null, ipAddress ?? null, existing.id);
      } else {
        const id = randomId();
        db.prepare('INSERT INTO shared_access_logs (id, access_id, guest_user_id, guest_name, guest_avatar, ip_address, failed_attempts, locked_until, last_login_at, last_active_at, created_at, last_action, last_action_at, total_views) VALUES (?, ?, ?, ?, ?, ?, 0, NULL, datetime(\'now\'), datetime(\'now\'), datetime(\'now\'), \'view_repo\', datetime(\'now\'), 1)')
          .run(id, token, guestUserId, guestName ?? null, guestAvatar ?? null, ipAddress ?? null);
      }
    }
  });

  txn();

  const guestToken = createGuestToken(token, access.repo_id, guestUserId ?? 'anonymous');

  const isProd = process.env.NODE_ENV === 'production';
  const cookieName = isProd ? '__Host-guest_token' : 'guest_token';
  const response = NextResponse.json({ success: true, guestToken, repoId: access.repo_id });

  response.cookies.set(cookieName, guestToken, {
    httpOnly: true,
    secure: isProd,
    sameSite: 'strict',
    path: '/',
    maxAge: 86400,
  });

  return response;
}
