import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import { createApiToken, validateApiToken } from '../../lib/auth/api-tokens';
import {
  sqliteApiTokenStore,
  sqliteInvestigationSessionStore,
  setTokenStoresForTesting,
  resetTokenStoresForTesting,
} from '../../lib/auth/api-token-store';
import {
  resolveIntelligenceCaller,
  resolveIntelligenceCallerSafe,
  assertLookupCapability,
  assertRemoteScanCapability,
  LOOKUP_GATE_ERROR,
  REMOTE_SCAN_GATE_ERROR,
  TOKEN_SCOPE_GATE_ERROR,
  NO_ACTIVE_SUBSCRIPTION_ERROR,
  NO_ACTIVE_SUBSCRIPTION_CODE,
} from '../../lib/auth/intelligence-auth';

const TEST_DB_PATH = path.join(__dirname, '..', '..', '..', 'tmp-test-intel-auth.db');

function createSqliteDb(): Database.Database {
  const db = new Database(TEST_DB_PATH);
  db.pragma('journal_mode = WAL');
  db.exec(`
    CREATE TABLE IF NOT EXISTS api_tokens (
      id TEXT PRIMARY KEY,
      subject_id TEXT NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      label TEXT,
      scopes TEXT NOT NULL DEFAULT '["consumer"]',
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      last_used_at INTEGER
    );
  `);
  return db;
}

let db: Database.Database;

vi.mock('@/lib/local-db', async () => {
  const actual = await vi.importActual('@/lib/local-db');
  const origGetDb = (actual as { getDb: () => Database.Database }).getDb;
  return {
    ...(actual as object),
    getDb: () => db || origGetDb(),
  };
});

const planMocks = vi.hoisted(() => ({ getEffectivePlan: vi.fn() }));

vi.mock('@/lib/plan-gate', () => ({
  getEffectivePlan: planMocks.getEffectivePlan,
}));

describe('resolveIntelligenceCaller', () => {
  beforeEach(() => {
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* fresh start */ }
    db = createSqliteDb();
  });

  afterEach(() => {
    db.close();
    try { fs.unlinkSync(TEST_DB_PATH); } catch { /* cleanup */ }
  });

  it('a session wins over a bad bearer token', async () => {
    const caller = await resolveIntelligenceCaller({ sessionUser: { id: 'session-user' }, bearerToken: 'sntl_garbage-token' });
    expect(caller).toEqual({ subjectId: 'session-user', mode: 'session' });
  });

  it('a session wins over a valid bearer token too', async () => {
    const created = await createApiToken({ subjectId: 'cli-user' });
    const caller = await resolveIntelligenceCaller({ sessionUser: { id: 'session-user' }, bearerToken: created.token });
    expect(caller).toEqual({ subjectId: 'session-user', mode: 'session' });
  });

  it('token-mode resolves a valid token to its subject and scopes', async () => {
    const created = await createApiToken({ subjectId: 'cli-user', scopes: ['scan'] });
    const caller = await resolveIntelligenceCaller({ sessionUser: null, bearerToken: created.token });
    expect(caller).toEqual({ subjectId: 'cli-user', mode: 'token', scopes: ['scan'] });
  });

  it('token-mode carries the consumer umbrella scope for legacy tokens', async () => {
    const created = await createApiToken({ subjectId: 'cli-user' });
    const caller = await resolveIntelligenceCaller({ sessionUser: null, bearerToken: created.token });
    expect(caller).toEqual({ subjectId: 'cli-user', mode: 'token', scopes: ['consumer'] });
  });

  it('returns null with no session and no token', async () => {
    expect(await resolveIntelligenceCaller({ sessionUser: null, bearerToken: null })).toBeNull();
    expect(await resolveIntelligenceCaller({ sessionUser: null, bearerToken: '' })).toBeNull();
  });

  it('returns null for an invalid token', async () => {
    expect(await resolveIntelligenceCaller({ sessionUser: null, bearerToken: 'sntl_not-a-real-token' })).toBeNull();
  });

  it('returns null for an expired token (expires_at in the past)', async () => {
    const created = await createApiToken({ subjectId: 'expired-user', expiresInDays: -1 });
    expect(await validateApiToken(created.token)).toBeNull();
    expect(await resolveIntelligenceCaller({ sessionUser: null, bearerToken: created.token })).toBeNull();
  });

  it('resolveIntelligenceCallerSafe: an invalid credential is 401, never an authorization', async () => {
    const bad = await resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken: 'sntl_nope' });
    expect(bad).toEqual({ ok: false, status: 401, error: 'Invalid or expired API token.' });

    const none = await resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken: null });
    expect(none).toEqual({ ok: false, status: 401, error: 'Invalid or expired API token.' });
  });

  it('resolveIntelligenceCallerSafe: a valid token resolves to its caller', async () => {
    const created = await createApiToken({ subjectId: 'cli-user', scopes: ['lookup'] });
    const ok = await resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken: created.token });
    expect(ok).toEqual({ ok: true, caller: { subjectId: 'cli-user', mode: 'token', scopes: ['lookup'] } });
  });

  it('resolveIntelligenceCallerSafe: an unreachable store is 503 and grants nothing', async () => {
    // Simulate the production backend being down: findByHash rejects.
    setTokenStoresForTesting({
      apiTokens: {
        ...sqliteApiTokenStore(db),
        async findByHash() {
          throw new Error('[token-store:findByHash] supabase unreachable');
        },
      },
      investigationSessions: sqliteInvestigationSessionStore(db),
    });
    try {
      const down = await resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken: 'sntl_anything' });
      expect(down).toEqual({
        ok: false,
        status: 503,
        error: 'Authentication backend unavailable.',
      });
      // And it must not throw out of the route-facing wrapper.
      await expect(
        resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken: 'sntl_anything' }),
      ).resolves.toBeDefined();
    } finally {
      resetTokenStoresForTesting();
    }
  });
});

describe('assertLookupCapability (fail-closed license gate)', () => {
  beforeEach(() => {
    planMocks.getEffectivePlan.mockReset();
  });

  it('denies a FREE-plan subject with 403', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('FREE');
    const r = await assertLookupCapability('free-user');
    expect(r).toEqual({ ok: false, status: 403, error: LOOKUP_GATE_ERROR });
  });

  it('denies a subject with no plan with 403 + NO_ACTIVE_SUBSCRIPTION', async () => {
    planMocks.getEffectivePlan.mockResolvedValue(null);
    const r = await assertLookupCapability('no-plan-user');
    expect(r).toEqual({ ok: false, status: 403, code: NO_ACTIVE_SUBSCRIPTION_CODE, error: NO_ACTIVE_SUBSCRIPTION_ERROR });
  });

  it('allows an ENTERPRISE-plan subject', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const r = await assertLookupCapability('ent-user');
    expect(r).toEqual({ ok: true });
  });

  it('never throws on resolution failure — fails closed with 403', async () => {
    planMocks.getEffectivePlan.mockRejectedValue(new Error('supabase down'));
    const r = await assertLookupCapability('error-user');
    expect(r).toEqual({ ok: false, status: 403, error: LOOKUP_GATE_ERROR });
  });

  it('a token limited to the scan scope is denied the lookup endpoint (least privilege)', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const caller = { subjectId: 'cli-user', mode: 'token' as const, scopes: ['scan'] };
    const r = await assertLookupCapability(caller.subjectId, caller);
    expect(r).toEqual({ ok: false, status: 403, error: TOKEN_SCOPE_GATE_ERROR });
  });

  it('a token with the lookup scope passes the lookup gate on a paid plan', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const caller = { subjectId: 'cli-user', mode: 'token' as const, scopes: ['lookup'] };
    expect(await assertLookupCapability(caller.subjectId, caller)).toEqual({ ok: true });
  });

  it('a consumer-umbrella token satisfies every capability (legacy behavior preserved)', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const consumer = { subjectId: 'legacy', mode: 'token' as const, scopes: ['consumer'] };
    expect(await assertLookupCapability(consumer.subjectId, consumer)).toEqual({ ok: true });
    expect(await assertRemoteScanCapability(consumer.subjectId, consumer)).toEqual({ ok: true });
  });

  it('a lookup-only token is denied the remote scan endpoint even with a paid plan', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const caller = { subjectId: 'cli-user', mode: 'token' as const, scopes: ['lookup'] };
    const r = await assertRemoteScanCapability(caller.subjectId, caller);
    expect(r).toEqual({ ok: false, status: 403, error: TOKEN_SCOPE_GATE_ERROR });
  });

  it('scan tokens with no scopes property (token caller) are treated as consumer', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const caller = { subjectId: 'bare', mode: 'token' as const };
    expect(await assertRemoteScanCapability(caller.subjectId, caller)).toEqual({ ok: true });
  });

  it('a session-mode caller is never scope-blocked (scopes only apply to tokens)', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    const session = { subjectId: 'web-user', mode: 'session' as const };
    expect(await assertLookupCapability(session.subjectId, session)).toEqual({ ok: true });
  });

  it('plan gate still wins for a paid plan mismatch after scope passes', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('FREE');
    const caller = { subjectId: 'cli-user', mode: 'token' as const, scopes: ['scan'] };
    const r = await assertRemoteScanCapability(caller.subjectId, caller);
    expect(r).toEqual({ ok: false, status: 403, error: REMOTE_SCAN_GATE_ERROR });
  });
});
