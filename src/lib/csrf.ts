/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { randomBytes } from 'crypto';
import { createRequire } from 'module';
import { NextRequest, NextResponse } from 'next/server';

const TOKEN_EXPIRY_MS = 3_600_000;
const MAX_MAP_SIZE = 10_000;
const LOCKOUT_THRESHOLD = 5;
const LOCKOUT_DURATION_MS = 1_800_000;
const RATE_LIMIT_WINDOW_MS = 900_000;

const ALLOWED_ORIGINS = [
  'https://sentinel-psi-nine.vercel.app',
  'http://localhost:3000',
  'http://localhost:3001',
];

interface CsrfEntry {
  token: string;
  userId: string;
  expiresAt: number;
}

interface FailedAttempt {
  count: number;
  firstAttempt: number;
  lastAttempt: number;
  lockedUntil: number | null;
}

const tokenMap = new Map<string, CsrfEntry>();
const userTokenMap = new Map<string, string>();
const failMap = new Map<string, FailedAttempt>();

function generateTokenString(): string {
  return randomBytes(32).toString('hex');
}

function isMapFull(): boolean {
  return tokenMap.size >= MAX_MAP_SIZE;
}

function evictOldest(): void {
  const entries = [...tokenMap.entries()].sort(([, a], [, b]) => a.expiresAt - b.expiresAt);
  const removeCount = Math.max(1, Math.floor(tokenMap.size * 0.2));
  for (let i = 0; i < removeCount && i < entries.length; i++) {
    const [token] = entries[i];
    const entry = entries[i][1];
    tokenMap.delete(token);
    if (userTokenMap.get(entry.userId) === token) {
      userTokenMap.delete(entry.userId);
    }
  }
}

export function cleanupExpiredTokens(): void {
  const now = Date.now();
  for (const [token, entry] of tokenMap) {
    if (entry.expiresAt <= now) {
      tokenMap.delete(token);
      if (userTokenMap.get(entry.userId) === token) {
        userTokenMap.delete(entry.userId);
      }
    }
  }
  for (const [userId, attempt] of failMap) {
    if (attempt.lockedUntil && attempt.lockedUntil <= now) {
      failMap.delete(userId);
    } else if (attempt.lastAttempt + RATE_LIMIT_WINDOW_MS <= now) {
      failMap.delete(userId);
    }
  }
}

function originMatchesAllowed(source: string): boolean {
  try {
    const parsed = new URL(source);
    const port = parsed.port || (parsed.protocol === 'https:' ? '443' : '80');
    const originTarget = `${parsed.protocol}//${parsed.hostname}:${port}`;
    return ALLOWED_ORIGINS.some(o => {
      const allowedUrl = new URL(o);
      const allowedPort = allowedUrl.port || (allowedUrl.protocol === 'https:' ? '443' : '80');
      return originTarget === `${allowedUrl.protocol}//${allowedUrl.hostname}:${allowedPort}`;
    });
  } catch {
    return false;
  }
}

function recordFailedAttempt(userId: string): void {
  const now = Date.now();
  const entry = failMap.get(userId) ?? { count: 0, firstAttempt: now, lastAttempt: now, lockedUntil: null };
  if (now - entry.lastAttempt > RATE_LIMIT_WINDOW_MS) {
    entry.count = 1;
    entry.firstAttempt = now;
  } else {
    entry.count++;
  }
  entry.lastAttempt = now;
  if (entry.count >= LOCKOUT_THRESHOLD) {
    entry.lockedUntil = now + LOCKOUT_DURATION_MS;
  }
  failMap.set(userId, entry);
}

export function getCsrfCookieName(): string {
  return process.env.NODE_ENV === 'production' ? '__Host-csrf-token' : 'csrf-token';
}

export function getCsrfHeaderName(): string {
  return 'X-CSRF-Token';
}

export function generateCsrfToken(userId: string): string {
  if (!userId) throw new Error('userId is required');
  cleanupExpiredTokens();
  if (isMapFull()) evictOldest();
  const token = generateTokenString();
  tokenMap.set(token, { token, userId, expiresAt: Date.now() + TOKEN_EXPIRY_MS });
  userTokenMap.set(userId, token);
  return token;
}

export function validateCsrfToken(
  userId: string,
  token: string,
  headers?: { origin?: string; referer?: string },
): { valid: boolean; reason?: string } {
  if (!userId) return { valid: false, reason: 'userId is required' };

  const failEntry = failMap.get(userId);
  if (failEntry) {
    if (failEntry.lockedUntil && failEntry.lockedUntil > Date.now()) {
      return { valid: false, reason: 'Account locked' };
    }
    if (failEntry.lockedUntil && failEntry.lockedUntil <= Date.now()) {
      failMap.delete(userId);
    } else if (failEntry.lastAttempt + RATE_LIMIT_WINDOW_MS <= Date.now()) {
      failMap.delete(userId);
    }
  }

  if (!token) {
    if (headers && (headers.origin || headers.referer)) {
      if (originMatchesAllowed(headers.origin || headers.referer!)) {
        return { valid: true };
      }
      recordFailedAttempt(userId);
      return { valid: false, reason: 'Origin not allowed' };
    }
    recordFailedAttempt(userId);
    return { valid: false, reason: 'Missing CSRF token' };
  }

  if (typeof token !== 'string' || !/^[0-9a-f]{64}$/i.test(token)) {
    recordFailedAttempt(userId);
    return { valid: false, reason: 'Invalid CSRF token' };
  }

  const entry = tokenMap.get(token);
  if (!entry) {
    recordFailedAttempt(userId);
    return { valid: false, reason: 'Invalid CSRF token' };
  }

  if (entry.expiresAt <= Date.now()) {
    tokenMap.delete(token);
    if (userTokenMap.get(entry.userId) === token) {
      userTokenMap.delete(entry.userId);
    }
    recordFailedAttempt(userId);
    return { valid: false, reason: 'Invalid CSRF token' };
  }

  if (entry.userId !== userId) {
    recordFailedAttempt(userId);
    return { valid: false, reason: 'Invalid CSRF token' };
  }

  failMap.delete(userId);

  // Consume token on use — prevents replay
  tokenMap.delete(token);
  if (userTokenMap.get(entry.userId) === token) {
    userTokenMap.delete(entry.userId);
  }

  return { valid: true };
}

export function rotateCsrfToken(userId: string): string {
  if (!userId) throw new Error('userId is required');
  const oldToken = userTokenMap.get(userId);
  if (oldToken) {
    tokenMap.delete(oldToken);
    userTokenMap.delete(userId);
  }
  return generateCsrfToken(userId);
}

export function persistToSqlite(dbPath?: string): void {
  try {
    const require = createRequire(import.meta.url);
    const Database = require('better-sqlite3') as new (path: string) => {
      pragma: (s: string) => void;
      exec: (s: string) => void;
      prepare: (s: string) => { run: (...args: unknown[]) => void; all: () => unknown[] };
      close: () => void;
    };
    const path = dbPath || './data/csrf.sqlite';
    const db = new Database(path);
    db.pragma('journal_mode = WAL');
    db.exec(`
      CREATE TABLE IF NOT EXISTS csrf_tokens (
        token TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      )
    `);
    const insert = db.prepare('INSERT OR REPLACE INTO csrf_tokens (token, user_id, expires_at) VALUES (?, ?, ?)');
    const del = db.prepare('DELETE FROM csrf_tokens');
    const transaction = () => { del.run(); for (const [token, entry] of tokenMap) { insert.run(token, entry.userId, entry.expiresAt); } };
    transaction();
    db.close();
  } catch {
    // SQLite not available — non-fatal
    // This fallback allows the token store to work purely in-memory
  }
}

export function loadFromSqlite(dbPath?: string): void {
  try {
    const require = createRequire(import.meta.url);
    const Database = require('better-sqlite3') as new (path: string) => {
      pragma: (s: string) => void;
      prepare: (s: string) => { all: () => Array<{ token: string; user_id: string; expires_at: number }> };
      close: () => void;
    };
    const path = dbPath || './data/csrf.sqlite';
    const db = new Database(path);
    const rows = db.prepare('SELECT token, user_id, expires_at FROM csrf_tokens').all();
    for (const row of rows) {
      if (row.expires_at > Date.now()) {
        tokenMap.set(row.token, { token: row.token, userId: row.user_id, expiresAt: row.expires_at });
        userTokenMap.set(row.user_id, row.token);
      }
    }
    db.close();
  } catch {
    // SQLite not available — non-fatal
  }
}

export function resetCsrfState(): void {
  tokenMap.clear();
  userTokenMap.clear();
  failMap.clear();
}

export function csrfGuard(request: NextRequest): NextResponse | null;
export function csrfGuard(
  userId: string,
  token: string | null,
  cookieToken: string | null,
  headers?: { origin?: string; referer?: string },
): { valid: boolean; reason?: string };
export function csrfGuard(
  first: string | NextRequest,
  token?: string | null,
  cookieToken?: string | null,
  headers?: { origin?: string; referer?: string },
): any {
  if (typeof first === 'object' && first !== null && 'headers' in first) {
    const request = first as NextRequest;
    const contentLength = request.headers.get('content-length');
    if (contentLength && parseInt(contentLength, 10) > 1_000_000) {
      console.warn(`[CSRF] Request body too large: ${contentLength} bytes`);
      return NextResponse.json({ error: 'Request body too large' }, { status: 413 });
    }

    const origin = request.headers.get('origin');
    const referer = request.headers.get('referer');
    const source = origin || referer || '';
    if (!originMatchesAllowed(source)) {
      console.warn(`[CSRF] Blocked request: Origin not allowed`);
      return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
    }
    return null;
  }

  const userId = first as string;
  const t = token ?? null;
  const ct = cookieToken ?? null;

  if (!t && !ct) {
    return validateCsrfToken(userId, '', headers);
  }

  if (t && ct && t !== ct) {
    recordFailedAttempt(userId);
    return { valid: false, reason: 'Invalid CSRF token' };
  }

  const effectiveToken = t || ct || '';
  return validateCsrfToken(userId, effectiveToken, headers);
}
