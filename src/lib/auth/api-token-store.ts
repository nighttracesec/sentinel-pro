import type Database from 'better-sqlite3';
import type { SupabaseClient } from '@supabase/supabase-js';
import { getSupabaseAdmin } from '@/lib/admin';
import { getDb } from '@/lib/local-db';

/**
 * Sentinel: token-backed store backends (P0-2b).
 *
 * ONE production backend, TWO environments:
 *
 *   production (`VERCEL=1`)  -> Supabase (Postgres) via the service-role client.
 *                               getDb() is NEVER called: it throws on Vercel
 *                               (src/lib/local-db.ts) and the SQLite file is an
 *                               operational cache, not an authority (ADR-0011).
 *   local / dev / tests      -> the SQLite mirror, so the existing offline suites
 *                               keep exercising the real SQL.
 *
 * There is deliberately no dual source of truth in production: the backend is
 * chosen by environment, not probed, and a production process that cannot reach
 * Supabase FAILS CLOSED (it never silently falls back to SQLite).
 *
 * This module owns persistence only. Hashing, scope normalization and expiry
 * policy live in api-tokens.ts, so both backends provably share one policy.
 */

export type TokenStoreBackend = 'supabase' | 'sqlite';

export interface ApiTokenRecord {
  id: string;
  subjectId: string;
  label: string | null;
  scopes: string[];
  /** Unix epoch MILLISECONDS (mirrors the SQLite column exactly). */
  expiresAt: number;
  createdAt: number;
  lastUsedAt: number | null;
}

export interface NewApiTokenRecord {
  id: string;
  subjectId: string;
  tokenHash: string;
  label: string | null;
  scopes: string[];
  expiresAt: number;
  createdAt: number;
}

export interface ApiTokenStore {
  readonly backend: TokenStoreBackend;
  /** Lookup is ALWAYS by sha256 hex digest — a raw token never reaches here. */
  findByHash(tokenHash: string): Promise<ApiTokenRecord | null>;
  insert(record: NewApiTokenRecord): Promise<void>;
  /** Best-effort usage tracking; must never fail auth. */
  touchLastUsed(id: string, at: number): Promise<void>;
  deleteById(id: string): Promise<boolean>;
  deleteOwnedBy(id: string, subjectId: string): Promise<boolean>;
  listAll(): Promise<ApiTokenRecord[]>;
  listBySubject(subjectId: string): Promise<ApiTokenRecord[]>;
}

export interface InvestigationSessionRecord {
  operationsUsed: number;
  resultsUsed: number;
  bytesUsed: number;
  sensitiveQueriesUsed: number;
}

export interface InvestigationSessionLimits {
  maxOperations: number;
  maxResults: number;
  maxBytes: number;
  maxSensitiveQueries: number;
}

export interface InvestigationSessionStore {
  readonly backend: TokenStoreBackend;
  load(tokenId: string): Promise<InvestigationSessionRecord | null>;
  /** Conditional upsert; see save_investigation_session in the migration. */
  save(
    tokenId: string,
    record: InvestigationSessionRecord,
    limits: InvestigationSessionLimits,
    updatedAt: number,
  ): Promise<void>;
}

export interface TokenStores {
  apiTokens: ApiTokenStore;
  investigationSessions: InvestigationSessionStore;
}

const DEFAULT_SCOPES = ['consumer'];

function normalizeStoredScopes(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    const scopes = raw.filter((s): s is string => typeof s === 'string');
    return scopes.length > 0 ? scopes : [...DEFAULT_SCOPES];
  }
  if (typeof raw === 'string') {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        const scopes = parsed.map((s) => String(s));
        return scopes.length > 0 ? scopes : [...DEFAULT_SCOPES];
      }
    } catch {
      // fall through to the default
    }
  }
  return [...DEFAULT_SCOPES];
}

function toEpochMs(value: unknown): number {
  const n = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(n) ? n : 0;
}

function toNullableEpochMs(value: unknown): number | null {
  if (value === null || value === undefined) return null;
  return toEpochMs(value);
}

// ── SQLite backend (local / dev / tests only) ────────────────────────────────

interface ApiTokenRow {
  id: string;
  subject_id: string;
  label: string | null;
  scopes: string;
  expires_at: number;
  created_at: number;
  last_used_at: number | null;
}

const API_TOKEN_COLUMNS =
  'id, subject_id, label, scopes, expires_at, created_at, last_used_at';

function mapSqliteToken(row: ApiTokenRow): ApiTokenRecord {
  return {
    id: row.id,
    subjectId: row.subject_id,
    label: row.label,
    scopes: normalizeStoredScopes(row.scopes),
    expiresAt: toEpochMs(row.expires_at),
    createdAt: toEpochMs(row.created_at),
    lastUsedAt: toNullableEpochMs(row.last_used_at),
  };
}

export function sqliteApiTokenStore(db: Database.Database): ApiTokenStore {
  return {
    backend: 'sqlite',
    async findByHash(tokenHash) {
      const row = db
        .prepare(`SELECT ${API_TOKEN_COLUMNS} FROM api_tokens WHERE token_hash = ?`)
        .get(tokenHash) as ApiTokenRow | undefined;
      return row ? mapSqliteToken(row) : null;
    },
    async insert(record) {
      db.prepare(
        `INSERT INTO api_tokens (id, subject_id, token_hash, label, scopes, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        record.id,
        record.subjectId,
        record.tokenHash,
        record.label,
        JSON.stringify(record.scopes),
        record.expiresAt,
        record.createdAt,
      );
    },
    async touchLastUsed(id, at) {
      try {
        db.prepare('UPDATE api_tokens SET last_used_at = ? WHERE id = ?').run(at, id);
      } catch {
        // Best-effort usage tracking — a failed write must never fail auth.
      }
    },
    async deleteById(id) {
      try {
        const result = db.prepare('DELETE FROM api_tokens WHERE id = ?').run(id);
        return result.changes > 0;
      } catch {
        // Idempotent by contract — deleting a missing token is a no-op.
        return false;
      }
    },
    async deleteOwnedBy(id, subjectId) {
      const result = db
        .prepare('DELETE FROM api_tokens WHERE id = ? AND subject_id = ?')
        .run(id, subjectId);
      return result.changes > 0;
    },
    async listAll() {
      const rows = db
        .prepare(`SELECT ${API_TOKEN_COLUMNS} FROM api_tokens ORDER BY created_at ASC`)
        .all() as ApiTokenRow[];
      return rows.map(mapSqliteToken);
    },
    async listBySubject(subjectId) {
      if (!subjectId) return [];
      const rows = db
        .prepare(
          `SELECT ${API_TOKEN_COLUMNS} FROM api_tokens WHERE subject_id = ? ORDER BY created_at DESC`,
        )
        .all(subjectId) as ApiTokenRow[];
      return rows.map(mapSqliteToken);
    },
  };
}

interface SessionRow {
  operations_used: number;
  results_used: number;
  bytes_used: number;
  sensitive_queries_used: number;
}

function mapSqliteSession(row: SessionRow): InvestigationSessionRecord {
  return {
    operationsUsed: Number(row.operations_used),
    resultsUsed: Number(row.results_used),
    bytesUsed: Number(row.bytes_used),
    sensitiveQueriesUsed: Number(row.sensitive_queries_used),
  };
}

export function sqliteInvestigationSessionStore(db: Database.Database): InvestigationSessionStore {
  return {
    backend: 'sqlite',
    async load(tokenId) {
      const row = db
        .prepare(
          `SELECT operations_used, results_used, bytes_used, sensitive_queries_used
           FROM investigation_sessions WHERE token_id = ?`,
        )
        .get(tokenId) as SessionRow | undefined;
      return row ? mapSqliteSession(row) : null;
    },
    async save(tokenId, record, limits, updatedAt) {
      db.prepare(
        `INSERT INTO investigation_sessions
           (token_id, operations_used, results_used, bytes_used, sensitive_queries_used, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(token_id) DO UPDATE SET
           operations_used = excluded.operations_used,
           results_used = excluded.results_used,
           bytes_used = excluded.bytes_used,
           sensitive_queries_used = excluded.sensitive_queries_used,
           updated_at = excluded.updated_at
         WHERE operations_used <= ? AND results_used <= ? AND bytes_used <= ? AND sensitive_queries_used <= ?`,
      ).run(
        tokenId,
        record.operationsUsed,
        record.resultsUsed,
        record.bytesUsed,
        record.sensitiveQueriesUsed,
        updatedAt,
        limits.maxOperations,
        limits.maxResults,
        limits.maxBytes,
        limits.maxSensitiveQueries,
      );
    },
  };
}

export function sqliteTokenStores(db: Database.Database): TokenStores {
  return {
    apiTokens: sqliteApiTokenStore(db),
    investigationSessions: sqliteInvestigationSessionStore(db),
  };
}

// ── Supabase backend (the ONLY production backend) ───────────────────────────

/**
 * PostgREST may hand BIGINT back as number or string depending on the column
 * shape, so every temporal field is coerced rather than trusted.
 */
function mapSupabaseToken(row: Record<string, unknown>): ApiTokenRecord {
  return {
    id: String(row.id),
    subjectId: String(row.subject_id),
    label: typeof row.label === 'string' ? row.label : null,
    scopes: normalizeStoredScopes(row.scopes),
    expiresAt: toEpochMs(row.expires_at),
    createdAt: toEpochMs(row.created_at),
    lastUsedAt: toNullableEpochMs(row.last_used_at),
  };
}

function storeError(context: string, error: { message?: string } | null): Error {
  return new Error(`[token-store:${context}] ${error?.message ?? 'unknown supabase error'}`);
}

export function supabaseApiTokenStore(client: SupabaseClient): ApiTokenStore {
  return {
    backend: 'supabase',
    async findByHash(tokenHash) {
      // The ONLY read path for a presented credential: an equality filter on the
      // sha256 hex digest. The raw token is never sent to the database.
      const { data, error } = await client
        .from('api_tokens')
        .select(API_TOKEN_COLUMNS)
        .eq('token_hash', tokenHash)
        .maybeSingle();
      if (error) throw storeError('findByHash', error);
      if (!data) return null;
      return mapSupabaseToken(data as unknown as Record<string, unknown>);
    },
    async insert(record) {
      const { error } = await client.from('api_tokens').insert({
        id: record.id,
        subject_id: record.subjectId,
        token_hash: record.tokenHash,
        label: record.label,
        scopes: record.scopes,
        expires_at: record.expiresAt,
        created_at: record.createdAt,
      });
      if (error) throw storeError('insert', error);
    },
    async touchLastUsed(id, at) {
      try {
        await client.from('api_tokens').update({ last_used_at: at }).eq('id', id);
      } catch {
        // Best-effort usage tracking — a failed write must never fail auth.
      }
    },
    async deleteById(id) {
      try {
        const { data, error } = await client
          .from('api_tokens')
          .delete()
          .eq('id', id)
          .select('id');
        if (error) return false;
        return Array.isArray(data) && data.length > 0;
      } catch {
        // Idempotent by contract.
        return false;
      }
    },
    async deleteOwnedBy(id, subjectId) {
      const { data, error } = await client
        .from('api_tokens')
        .delete()
        .eq('id', id)
        .eq('subject_id', subjectId)
        .select('id');
      if (error) throw storeError('deleteOwnedBy', error);
      return Array.isArray(data) && data.length > 0;
    },
    async listAll() {
      const { data, error } = await client
        .from('api_tokens')
        .select(API_TOKEN_COLUMNS)
        .order('created_at', { ascending: true });
      if (error) throw storeError('listAll', error);
      return ((data ?? []) as unknown as Record<string, unknown>[]).map(mapSupabaseToken);
    },
    async listBySubject(subjectId) {
      if (!subjectId) return [];
      const { data, error } = await client
        .from('api_tokens')
        .select(API_TOKEN_COLUMNS)
        .eq('subject_id', subjectId)
        .order('created_at', { ascending: false });
      if (error) throw storeError('listBySubject', error);
      return ((data ?? []) as unknown as Record<string, unknown>[]).map(mapSupabaseToken);
    },
  };
}

export function supabaseInvestigationSessionStore(client: SupabaseClient): InvestigationSessionStore {
  return {
    backend: 'supabase',
    async load(tokenId) {
      const { data, error } = await client
        .from('investigation_sessions')
        .select('operations_used, results_used, bytes_used, sensitive_queries_used')
        .eq('token_id', tokenId)
        .maybeSingle();
      if (error) throw storeError('session.load', error);
      if (!data) return null;
      return mapSqliteSession(data as unknown as SessionRow);
    },
    async save(tokenId, record, limits, updatedAt) {
      // Atomic single-statement write with the existing-row guard applied in the
      // database (see save_investigation_session). A read-then-write here would
      // race: two concurrent requests with the same token could each load the
      // old counters and then both write, losing an increment and letting a
      // caller walk its budget back into range.
      //
      // The guard is `existing_counters <= limits` on the STORED row: once a
      // ledger is at or past a limit, a late/replaying save is dropped rather
      // than allowed to overwrite the counters.
      const { error } = await client.rpc('save_investigation_session', {
        p_token_id: tokenId,
        p_operations_used: record.operationsUsed,
        p_results_used: record.resultsUsed,
        p_bytes_used: record.bytesUsed,
        p_sensitive_queries_used: record.sensitiveQueriesUsed,
        p_updated_at: updatedAt,
        p_max_operations: limits.maxOperations,
        p_max_results: limits.maxResults,
        p_max_bytes: limits.maxBytes,
        p_max_sensitive_queries: limits.maxSensitiveQueries,
      });
      if (error) throw storeError('session.save', error);
    },
  };
}

export function supabaseTokenStores(client: SupabaseClient): TokenStores {
  return {
    apiTokens: supabaseApiTokenStore(client),
    investigationSessions: supabaseInvestigationSessionStore(client),
  };
}

// ── Backend selection ───────────────────────────────────────────────────────

/** Production means Vercel serverless, where better-sqlite3 cannot load. */
export function isProductionRuntime(): boolean {
  return process.env.VERCEL === '1';
}

let adminClient: SupabaseClient | null = null;

function getAdminClient(): SupabaseClient {
  if (!adminClient) adminClient = getSupabaseAdmin();
  return adminClient;
}

let override: TokenStores | null = null;

/**
 * Injected backend (offline tests). Passing `null` restores environment
 * selection. Never called in production code paths.
 */
export function setTokenStoresForTesting(stores: TokenStores | null): void {
  override = stores;
}

/** Drops the memoized service client so a test can swap the mock. */
export function resetTokenStoresForTesting(): void {
  override = null;
  adminClient = null;
}

export function getTokenStores(): TokenStores {
  if (override) return override;
  return isProductionRuntime()
    ? supabaseTokenStores(getAdminClient())
    : sqliteTokenStores(getDb());
}
