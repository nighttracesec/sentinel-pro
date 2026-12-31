import crypto from 'crypto';
import { getDb } from './local-db';
import { encrypt, decrypt } from './crypto';

const PBKDF2_ITERATIONS = 100000;
const KEY_LENGTH = 32;
const PBKDF2_DIGEST = 'sha512';

export interface SharedAccess {
  id: string;
  repo_id: string;
  owner_id: string;
  password_hash: string;
  password_salt: string;
  expires_at: string | null;
  is_active: number;
  created_at: string;
}

export interface SharedAccessLog {
  id: string;
  access_id: string;
  guest_user_id: string;
  guest_name: string | null;
  guest_avatar: string | null;
  ip_address: string | null;
  last_active_at: string | null;
  last_login_at: string;
  failed_attempts: number;
  locked_until: string | null;
  is_online: number;
  created_at: string;
  last_action: string;
  last_action_at: string | null;
  total_views: number;
}

export function hashAccessPassword(password: string, salt?: string): { hash: string; salt: string } {
  const s = salt || crypto.randomBytes(16).toString('hex');
  const key = crypto.pbkdf2Sync(password, `access-share-${s}`, PBKDF2_ITERATIONS, KEY_LENGTH, PBKDF2_DIGEST);
  return { hash: key.toString('hex'), salt: s };
}

export function verifyAccessPassword(password: string, hash: string, salt: string): boolean {
  const { hash: computed } = hashAccessPassword(password, salt);
  if (computed.length !== hash.length) return false;
  return crypto.timingSafeEqual(Buffer.from(computed), Buffer.from(hash));
}

export function createGuestToken(accessId: string, repoId: string, guestUserId: string): string {
  return encrypt({ accessId, repoId, guestUserId, type: 'GUEST_SESSION' });
}

export function parseGuestToken(token: string): { accessId: string; repoId: string; guestUserId: string } | null {
  const result = decrypt(token);
  if (!result || typeof result !== 'object') return null;
  const obj = result as Record<string, unknown>;
  if (obj.type !== 'GUEST_SESSION') return null;
  return result as { accessId: string; repoId: string; guestUserId: string };
}

export function getDurationMs(duration: string): number | null {
  const map: Record<string, number | null> = {
    '1d': 86_400_000,
    '1w': 604_800_000,
    '1m': 2_592_000_000,
    '6m': 15_552_000_000,
    '1y': 31_536_000_000,
    unlimited: null,
  };
  return map[duration] ?? null;
}

export function getSharedAccess(token: string): SharedAccess | null {
  try {
    const db = getDb();
    const row = db.prepare('SELECT * FROM shared_access WHERE id = ?').get(token) as SharedAccess | undefined;
    return row || null;
  } catch {
    return null;
  }
}

export function getAccessByRepoAndOwner(repoId: string, ownerId: string): SharedAccess | null {
  try {
    const db = getDb();
    const row = db.prepare('SELECT * FROM shared_access WHERE repo_id = ? AND owner_id = ?').get(repoId, ownerId) as SharedAccess | undefined;
    return row || null;
  } catch {
    return null;
  }
}

export function isAccessExpired(access: SharedAccess): boolean {
  if (!access.is_active) return true;
  if (!access.expires_at) return false;
  return new Date(access.expires_at) < new Date();
}

export function isGuestLocked(accessId: string): { locked: boolean; lockedUntil: string | null } {
  try {
    const db = getDb();
    const row = db.prepare(`
      SELECT MAX(locked_until) as locked_until
      FROM shared_access_logs
      WHERE access_id = ? AND locked_until IS NOT NULL AND datetime(locked_until) > datetime('now')
    `).get(accessId) as { locked_until: string | null } | undefined;
    if (row?.locked_until) return { locked: true, lockedUntil: row.locked_until };
    return { locked: false, lockedUntil: null };
  } catch {
    return { locked: false, lockedUntil: null };
  }
}

export function getGuestAttempts(accessId: string, guestUserId: string): number {
  try {
    const db = getDb();
    const row = db.prepare('SELECT failed_attempts FROM shared_access_logs WHERE access_id = ? AND guest_user_id = ?').get(accessId, guestUserId) as { failed_attempts: number } | undefined;
    return row?.failed_attempts ?? 0;
  } catch {
    return 0;
  }
}

export function getCollaborators(accessId: string): SharedAccessLog[] {
  try {
    const db = getDb();
    return db.prepare('SELECT * FROM shared_access_logs WHERE access_id = ? ORDER BY last_login_at DESC').all(accessId) as SharedAccessLog[];
  } catch {
    return [];
  }
}

export function randomId(): string {
  return crypto.randomUUID();
}
