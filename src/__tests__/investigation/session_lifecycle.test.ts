/**
 * Investigation API — short-lived credential lifecycle + session binding.
 *
 * A short-lived token (expiresInMinutes) must resolve, expose a stable token id,
 * and bind the composed investigation session across requests: the budget lives
 * in `investigation_sessions` keyed by token_id, not in the request object. A
 * revoked token must fail closed AND lose its session (budget is inert without
 * a valid token).
 *
 * Unlike gateway_security, this suite uses the REAL principal resolver and REAL
 * api_tokens/local-db: auth + session persistence are exercised end-to-end.
 * Only the supabase/scanner authorities are mocked.
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import { NextRequest } from 'next/server';
import { POST } from '../../app/api/investigation/query/route';
import { createApiToken, revokeApiToken, validateApiToken } from '@/lib/auth/api-tokens';
import { resolveInvestigationPrincipal } from '@/lib/investigation/principal';
import {
  loadOrCreateInvestigationSession,
  saveInvestigationSession,
} from '@/lib/investigation/session_store';
import { createSessionBudget, DEFAULT_SESSION_LIMITS } from '@/lib/investigation/session';
import { getDb } from '@/lib/local-db';

const mocks = vi.hoisted(() => ({
  isAdmin: vi.fn(),
  getSupabaseAdmin: vi.fn(),
  checkCapability: vi.fn(),
  getEffectivePlan: vi.fn(),
  createAuditLog: vi.fn(),
  resolveOwnedRepo: vi.fn(),
  computeDependencyIntelligence: vi.fn(),
  getObservationsByPackage: vi.fn(),
  getAllEvidenceObservations: vi.fn(),
  getCachedPackageReputation: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({ isAdmin: mocks.isAdmin, getSupabaseAdmin: mocks.getSupabaseAdmin }));
vi.mock('@/lib/plan-gate', () => ({ checkCapability: mocks.checkCapability, getEffectivePlan: mocks.getEffectivePlan }));
vi.mock('@/lib/audit', () => ({ createAuditLog: mocks.createAuditLog }));
vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));
vi.mock('@/lib/scanner/content_intel_dashboard', () => ({ computeDependencyIntelligence: mocks.computeDependencyIntelligence }));
vi.mock('@/lib/scanner/content_intel_evidence', () => ({
  getObservationsByPackage: mocks.getObservationsByPackage,
  getAllEvidenceObservations: mocks.getAllEvidenceObservations,
}));
vi.mock('@/lib/scanner/reputation_cache', () => ({ getCachedPackageReputation: mocks.getCachedPackageReputation }));

const createdTokenIds: string[] = [];

function makeRequest(body: unknown, token: string): NextRequest {
  return new NextRequest('http://localhost:3000/api/investigation/query', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
  });
}

function sessionRow(tokenId: string): { operations_used: number } | undefined {
  return getDb()
    .prepare('SELECT operations_used FROM investigation_sessions WHERE token_id = ?')
    .get(tokenId) as { operations_used: number } | undefined;
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.isAdmin.mockResolvedValue(true);
  mocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
  mocks.checkCapability.mockResolvedValue(true);
  mocks.createAuditLog.mockResolvedValue(undefined);
  mocks.getCachedPackageReputation.mockReturnValue(null);
  mocks.computeDependencyIntelligence.mockReturnValue({ packages: [] });
  mocks.getAllEvidenceObservations.mockReturnValue([]);
});

afterAll(() => {
  for (const id of createdTokenIds) {
    revokeApiToken(id);
    getDb().prepare('DELETE FROM investigation_sessions WHERE token_id = ?').run(id);
  }
});

describe('short-lived credential lifecycle (expiresInMinutes)', () => {
  it('createApiToken supports a minute-granular expiry that validateApiToken honors', async () => {
    const before = Date.now();
    const { token, id } = await createApiToken({ subjectId: 'session-operator', label: 'investigation-shortlived', expiresInMinutes: 10 });
    createdTokenIds.push(id);
    const after = Date.now();

    const validated = await validateApiToken(token);
    expect(validated).not.toBeNull();
    expect(validated!.expiresAt).toBeGreaterThanOrEqual(before + 600_000);
    expect(validated!.expiresAt).toBeLessThanOrEqual(after + 600_000);
    expect(validated!.expiresAt).toBeLessThanOrEqual(after + 610_000);
  });

  it('a zero-minute token is expired immediately (fail closed)', async () => {
    const { token, id } = await createApiToken({ subjectId: 'session-operator', label: 'investigation-zero', expiresInMinutes: 0 });
    createdTokenIds.push(id);
    expect(await validateApiToken(token)).toBeNull();
  });

  it('a token without expiresInMinutes keeps the day-granular default', async () => {
    const { token, id } = await createApiToken({ subjectId: 'session-operator', label: 'investigation-default' });
    createdTokenIds.push(id);
    const validated = await validateApiToken(token);
    expect(validated).not.toBeNull();
    expect(validated!.expiresAt).toBeGreaterThan(Date.now() + 360 * 24 * 60 * 60 * 1000);
  });
});

describe('INV-19 — token-bound session identity', () => {
  it('the resolved principal exposes the token id for session keying', async () => {
    const { token, id } = await createApiToken({ subjectId: 'session-operator', label: 'investigation-session-key' });
    createdTokenIds.push(id);
    const principal = (await resolveInvestigationPrincipal(token)) as { owner: { tokenId?: string } } | null;
    expect(principal?.owner.tokenId).toBe(id);
  });
});

describe('INV-19 — persistent investigation session (token_id keyed)', () => {
  it('loadOrCreate returns fresh budget with documented defaults on first touch', async () => {
    const budget = await loadOrCreateInvestigationSession('fresh-session-token');
    expect(budget.operationsUsed).toBe(0);
    expect(budget.resultsUsed).toBe(0);
    expect(budget.bytesUsed).toBe(0);
    expect(budget.sensitiveQueriesUsed).toBe(0);
    expect(budget.maxOperations).toBe(DEFAULT_SESSION_LIMITS.maxOperations);
    expect(budget.maxSensitiveQueries).toBe(DEFAULT_SESSION_LIMITS.maxSensitiveQueries);
  });

  it('saveInvestigationSession persists counters that a later load observes (cross-request binding)', async () => {
    const tokenId = 'persistent-session-token';
    const budget = createSessionBudget();
    budget.operationsUsed = 3;
    budget.resultsUsed = 12;
    budget.bytesUsed = 4096;
    budget.sensitiveQueriesUsed = 1;
    await saveInvestigationSession(tokenId, budget);

    const reloaded = await loadOrCreateInvestigationSession(tokenId);
    expect(reloaded.operationsUsed).toBe(3);
    expect(reloaded.resultsUsed).toBe(12);
    expect(reloaded.bytesUsed).toBe(4096);
    expect(reloaded.sensitiveQueriesUsed).toBe(1);
    expect(reloaded.maxOperations).toBe(DEFAULT_SESSION_LIMITS.maxOperations);

    getDb().prepare('DELETE FROM investigation_sessions WHERE token_id = ?').run(tokenId);
  });

  it('a revoked token fails closed with no budget row reachable', async () => {
    const { token, id } = await createApiToken({ subjectId: 'session-operator', label: 'investigation-session-revoke' });
    createdTokenIds.push(id);
    await saveInvestigationSession(id, createSessionBudget());
    expect(await validateApiToken(token)).not.toBeNull();

    await revokeApiToken(id);
    expect(await validateApiToken(token)).toBeNull();
    expect(await resolveInvestigationPrincipal(token)).toBeNull();
  });

  // Parity guard: the SQLite conditional upsert must enforce exactly the same
  // rule as save_investigation_session in migration 20260930000003, otherwise
  // local/test behavior would diverge from production.
  it('SQLite guard: a late save cannot walk an over-limit ledger back into budget', async () => {
    const tokenId = 'guard-over-limit';
    getDb()
      .prepare(
        `INSERT INTO investigation_sessions
           (token_id, operations_used, results_used, bytes_used, sensitive_queries_used, updated_at)
         VALUES (?, 1, 1, 1, ?, 1)`,
      )
      .run(tokenId, DEFAULT_SESSION_LIMITS.maxSensitiveQueries + 1);

    const replay = createSessionBudget();
    replay.operationsUsed = 1;
    replay.resultsUsed = 1;
    replay.bytesUsed = 1;
    replay.sensitiveQueriesUsed = 0;
    await saveInvestigationSession(tokenId, replay);

    const reloaded = await loadOrCreateInvestigationSession(tokenId);
    expect(reloaded.sensitiveQueriesUsed).toBe(DEFAULT_SESSION_LIMITS.maxSensitiveQueries + 1);
    expect(reloaded.operationsUsed).toBe(1);

    getDb().prepare('DELETE FROM investigation_sessions WHERE token_id = ?').run(tokenId);
  });

  it('SQLite guard: a counter exactly AT the limit still persists (<= boundary)', async () => {
    const tokenId = 'guard-at-limit';
    getDb()
      .prepare(
        `INSERT INTO investigation_sessions
           (token_id, operations_used, results_used, bytes_used, sensitive_queries_used, updated_at)
         VALUES (?, 1, 1, 1, ?, 1)`,
      )
      .run(tokenId, DEFAULT_SESSION_LIMITS.maxSensitiveQueries);

    const budget = createSessionBudget();
    budget.operationsUsed = 2;
    budget.resultsUsed = 2;
    budget.bytesUsed = 2;
    budget.sensitiveQueriesUsed = DEFAULT_SESSION_LIMITS.maxSensitiveQueries;
    await saveInvestigationSession(tokenId, budget);

    const reloaded = await loadOrCreateInvestigationSession(tokenId);
    expect(reloaded.operationsUsed).toBe(2);
    expect(reloaded.sensitiveQueriesUsed).toBe(DEFAULT_SESSION_LIMITS.maxSensitiveQueries);

    getDb().prepare('DELETE FROM investigation_sessions WHERE token_id = ?').run(tokenId);
  });
});

describe('INV-19 — route binds the session to the token across requests', () => {
  it('two requests with the same token share one persisted budget (reputation_lookup)', async () => {
    const { token, id } = await createApiToken({ subjectId: 'session-operator', label: 'investigation-session-e2e' });
    createdTokenIds.push(id);

    const op = { operation: 'security.reputation_lookup', input: { package: 'lodash', version: '4.17.21' } };

    const first = await POST(makeRequest(op, token));
    expect(first.status).toBe(200);
    const second = await POST(makeRequest(op, token));
    expect(second.status).toBe(200);

    const row = sessionRow(id);
    expect(row).toBeDefined();
    expect(row!.operations_used).toBe(2);
  });

  it('after revoke, the same token is rejected at the route boundary (403)', async () => {
    const { token, id } = await createApiToken({ subjectId: 'session-operator', label: 'investigation-session-revoke-e2e' });
    createdTokenIds.push(id);

    const op = { operation: 'security.reputation_lookup', input: { package: 'lodash', version: '4.17.21' } };
    expect((await POST(makeRequest(op, token))).status).toBe(200);

    await revokeApiToken(id);
    const after = await POST(makeRequest(op, token));
    expect(after.status).toBe(403);
    const body = await after.json();
    expect(body.error).toBe('FORBIDDEN');
  });
});
