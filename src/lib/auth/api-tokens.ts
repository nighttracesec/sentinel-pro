import crypto from 'crypto';
import { getTokenStores } from '@/lib/auth/api-token-store';

/**
 * API tokens for non-browser clients (CLI, Oracle).
 *
 * A raw token has the shape `sntl_` + base64url(crypto.randomBytes(32)) and is
 * handed back exactly once at creation time. Only its sha256 hex digest is ever
 * persisted — neither the raw token nor the hash may leave this module.
 *
 * P0-2b: persistence moved off the SQLite mirror. The functions are now async
 * and delegate to the environment-selected backend
 * (src/lib/auth/api-token-store.ts): Supabase in production, SQLite for
 * local/dev/tests. This module keeps ALL policy (hashing, scope normalization,
 * expiry, revocation, last-used tracking) so both backends provably behave the
 * same; the stores only move rows.
 */

export interface CreateApiTokenInput {
  subjectId: string;
  label?: string | null;
  expiresInDays?: number;
  /** Minute-granular expiry for short-lived sessions (agents/MCP). Takes
   *  precedence over expiresInDays when both are provided. */
  expiresInMinutes?: number;
  /** Least-privilege scopes. Defaults to ['consumer'] (all consumer
   *  capabilities). Specific scopes restrict the token to the matching
   *  endpoints: 'scan' (remote manifest scans), 'lookup' (content-intel
   *  lookups/matches), 'contribute' (intelligence contributions), 'oracle'
   *  (merge-authority integrations). 'consumer' satisfies every capability
   *  and is kept for tokens minted before scoping existed. */
  scopes?: string[];
}

export interface CreateApiTokenResult {
  token: string;
  id: string;
  expiresAt: number;
}

export interface ValidApiToken {
  id: string;
  subjectId: string;
  scopes: string[];
  expiresAt: number;
}

export interface ApiTokenListItem {
  id: string;
  subjectId: string;
  label: string | null;
  scopes: string[];
  expiresAt: number;
  createdAt: number;
  lastUsedAt: number | null;
}

const DEFAULT_EXPIRY_DAYS = 365;
const KNOWN_SCOPES = new Set(['consumer', 'scan', 'lookup', 'contribute', 'oracle', 'events:read']);

function normalizeScopes(raw: string[] | undefined): string[] {
  if (!Array.isArray(raw) || raw.length === 0) return ['consumer'];
  const scopes = [...new Set(raw)].filter((s) => typeof s === 'string' && KNOWN_SCOPES.has(s));
  return scopes.length > 0 ? scopes : ['consumer'];
}

export function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export async function createApiToken({
  subjectId,
  label,
  expiresInDays = DEFAULT_EXPIRY_DAYS,
  expiresInMinutes,
  scopes,
}: CreateApiTokenInput): Promise<CreateApiTokenResult> {
  const id = crypto.randomUUID();
  const now = Date.now();
  const expiresAt = expiresInMinutes != null
    ? now + expiresInMinutes * 60 * 1000
    : now + expiresInDays * 24 * 60 * 60 * 1000;
  const token = `sntl_${crypto.randomBytes(32).toString('base64url')}`;
  const normalized = normalizeScopes(scopes);

  await getTokenStores().apiTokens.insert({
    id,
    subjectId,
    tokenHash: hashToken(token),
    label: label ?? null,
    scopes: normalized,
    expiresAt,
    createdAt: now,
  });

  return { token, id, expiresAt };
}

export async function validateApiToken(rawToken: string): Promise<ValidApiToken | null> {
  if (!rawToken || typeof rawToken !== 'string' || rawToken.length === 0) return null;

  const store = getTokenStores().apiTokens;
  const row = await store.findByHash(hashToken(rawToken));
  if (!row) return null;
  // expires_at is stored in ms (Date.now() based) and compared to Date.now()
  // in ms. A token is expired the instant its expires_at passes now (inclusive
  // boundary), so a token with expires_at == now must be rejected.
  if (row.expiresAt <= Date.now()) return null;

  try {
    await store.touchLastUsed(row.id, Date.now());
  } catch {
    // Best-effort usage tracking — a failed write must never fail auth.
  }

  return {
    id: row.id,
    subjectId: row.subjectId,
    scopes: row.scopes,
    expiresAt: row.expiresAt,
  };
}

export async function revokeApiToken(id: string): Promise<void> {
  try {
    await getTokenStores().apiTokens.deleteById(id);
  } catch {
    // Idempotent by contract — deleting a missing token is a no-op.
  }
}

export async function listApiTokens(): Promise<ApiTokenListItem[]> {
  // Deliberately excludes token_hash and never exposes the raw token: the store
  // SELECT list omits the digest column entirely.
  const rows = await getTokenStores().apiTokens.listAll();

  return rows.map((row) => ({
    id: row.id,
    subjectId: row.subjectId,
    label: row.label,
    scopes: row.scopes,
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
    lastUsedAt: row.lastUsedAt,
  }));
}

/** Tokens owned by a single subject (self-service list — own tokens only). */
export async function listApiTokensForSubject(subjectId: string): Promise<ApiTokenListItem[]> {
  if (!subjectId || typeof subjectId !== 'string') return [];
  const rows = await getTokenStores().apiTokens.listBySubject(subjectId);

  return rows.map((row) => ({
    id: row.id,
    subjectId: row.subjectId,
    label: row.label,
    scopes: row.scopes,
    expiresAt: row.expiresAt,
    createdAt: row.createdAt,
    lastUsedAt: row.lastUsedAt,
  }));
}

export async function deleteApiTokenOwnedBy(id: string, subjectId: string): Promise<boolean> {
  return getTokenStores().apiTokens.deleteOwnedBy(id, subjectId);
}
