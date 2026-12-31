/**
 * Sentinel: Investigation gateway — persistent session ledger (INV-19).
 *
 * Binds the composed session budget to the TOKEN, not the request. The budget
 * is keyed by the api_tokens row id, so an agent/MCP caller cannot reset its
 * limits by issuing a fresh request — only token rotation (a new short-lived
 * token) or revocation resets them.
 *
 * The ledger is an OPERATIONAL counter: it never authorizes anything by itself.
 * A revoked/expired token is rejected by the auth authority before this store is
 * ever consulted, leaving any stale row inert. Limits are never persisted here —
 * DEFAULT_SESSION_LIMITS (session.ts) stays the single source of truth.
 *
 * Concurrency note: the write is a single conditional upsert
 * (Supabase: save_investigation_session RPC; SQLite: ON CONFLICT … WHERE), so
 * two racing requests with the same token cannot both walk the counters back
 * into budget. The read-modify-write around it is still not a transaction, so a
 * genuine race can under-count by one request — acceptable for a
 * single-operator local gateway, and the conditional write bounds the window.
 *
 * P0-2b: persistence is Supabase in production, SQLite for local/dev/tests
 * (src/lib/auth/api-token-store.ts).
 */
import {
  getTokenStores,
  type InvestigationSessionLimits,
} from '@/lib/auth/api-token-store';
import { createSessionBudget, DEFAULT_SESSION_LIMITS, type SessionBudget } from '@/lib/investigation/session';

const LIMITS: InvestigationSessionLimits = {
  maxOperations: DEFAULT_SESSION_LIMITS.maxOperations,
  maxResults: DEFAULT_SESSION_LIMITS.maxResults,
  maxBytes: DEFAULT_SESSION_LIMITS.maxBytes,
  maxSensitiveQueries: DEFAULT_SESSION_LIMITS.maxSensitiveQueries,
};

export async function loadOrCreateInvestigationSession(tokenId: string): Promise<SessionBudget> {
  const row = await getTokenStores().investigationSessions.load(tokenId);

  if (!row) return createSessionBudget();

  return {
    ...createSessionBudget(),
    operationsUsed: Number(row.operationsUsed),
    resultsUsed: Number(row.resultsUsed),
    bytesUsed: Number(row.bytesUsed),
    sensitiveQueriesUsed: Number(row.sensitiveQueriesUsed),
  };
}

export async function saveInvestigationSession(tokenId: string, budget: SessionBudget): Promise<void> {
  await getTokenStores().investigationSessions.save(
    tokenId,
    {
      operationsUsed: budget.operationsUsed,
      resultsUsed: budget.resultsUsed,
      bytesUsed: budget.bytesUsed,
      sensitiveQueriesUsed: budget.sensitiveQueriesUsed,
    },
    LIMITS,
    Date.now(),
  );
}
