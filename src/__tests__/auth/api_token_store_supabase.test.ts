/* eslint-disable @typescript-eslint/no-explicit-any */
/**
 * Offline coverage for the Supabase-backed token/session store (P0-2b).
 *
 * No live database and no network: a fake PostgREST-shaped client is injected
 * via setTokenStoresForTesting, so every assertion here is deterministic and
 * runs in CI. The SQLite suites prove the SQL is right; this suite proves the
 * PRODUCTION backend is wired correctly — hash-only lookup, exact column list,
 * the conditional session RPC, and fail-closed behavior when Supabase is down.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type { SupabaseClient } from '@supabase/supabase-js';
import { createApiToken, validateApiToken, revokeApiToken, listApiTokens, listApiTokensForSubject, deleteApiTokenOwnedBy, hashToken } from '../../lib/auth/api-tokens';
import { loadOrCreateInvestigationSession, saveInvestigationSession } from '../../lib/investigation/session_store';
import { createSessionBudget } from '../../lib/investigation/session';
import {
  supabaseTokenStores,
  setTokenStoresForTesting,
  resetTokenStoresForTesting,
  isProductionRuntime,
} from '../../lib/auth/api-token-store';
import { resolveIntelligenceCallerSafe } from '../../lib/auth/intelligence-auth';

interface Row {
  [key: string]: unknown;
}

/**
 * Minimal PostgREST stand-in. It understands just enough of the builder chain to
 * prove WHICH columns are requested and WHICH filters are applied — that is the
 * part that matters for the credential path.
 */
function fakeSupabase(seed: Row[] = []) {
  const rows: Row[] = seed.map((r) => ({ ...r }));
  const calls: Array<{ op: string; table?: string; column?: string; value?: unknown; select?: string; args?: Row }> = [];
  let failNext = false;

  const applyFilter = (r: Row, filters: Array<[string, unknown]>) =>
    filters.every(([col, val]) => String(r[col]) === String(val));

  function makeBuilder(table: string) {
    const filters: Array<[string, unknown]> = [];
    let selectCols = '*';
    let op = 'select';
    let single = false;
    const payload: Row = {};

    const b: any = {
      select(cols: string) {
        calls.push({ op: 'select', table, select: cols });
        selectCols = cols;
        return b;
      },
      eq(col: string, val: unknown) {
        calls.push({ op: 'eq', table, column: col, value: val });
        filters.push([col, val]);
        return b;
      },
      maybeSingle() {
        single = true;
        return b;
      },
      order() {
        return b;
      },
      insert(row: Row) {
        op = 'insert';
        Object.assign(payload, row);
        calls.push({ op: 'insert', table, args: { ...row } });
        return b;
      },
      update(row: Row) {
        op = 'update';
        Object.assign(payload, row);
        calls.push({ op: 'update', table, args: { ...row } });
        return b;
      },
      delete() {
        op = 'delete';
        calls.push({ op: 'delete', table });
        return b;
      },
      then(resolve: (v: any) => unknown) {
        if (failNext) return resolve({ data: null, error: { message: 'simulated outage' } });

        if (op === 'insert') {
          rows.push({ ...payload, __table: table });
          return resolve({ data: null, error: null });
        }
        if (op === 'update') {
          const matched = rows.filter((r) => r.__table === table && applyFilter(r, filters));
          for (const r of matched) Object.assign(r, payload);
          return resolve({ data: null, error: null });
        }
        if (op === 'delete') {
          const keep: Row[] = [];
          const removed: Row[] = [];
          for (const r of rows) {
            if (r.__table === table && applyFilter(r, filters)) removed.push(r);
            else keep.push(r);
          }
          rows.length = 0;
          rows.push(...keep);
          return resolve({ data: removed.map((r) => ({ id: r.id })), error: null });
        }

        // op === 'select'
        const matched = rows.filter(
          (r) => (r.__table === table || r.__table === undefined) && applyFilter(r, filters),
        );
        const projected = matched.map((r) => {
          if (selectCols === '*') return { ...r };
          const out: Row = {};
          for (const col of selectCols.split(',').map((c) => c.trim())) {
            if (col in r) out[col] = r[col];
          }
          return out;
        });
        if (single) return resolve({ data: projected.length ? projected[0] : null, error: null });
        return resolve({ data: projected, error: null });
      },
    };
    return b;
  }

  const client: any = {
    from(table: string) {
      return makeBuilder(table);
    },
    rpc(fn: string, args: Row) {
      calls.push({ op: 'rpc', args });
      if (failNext) return Promise.resolve({ data: null, error: { message: 'simulated outage' } });
      // Mirror the SQL guard EXACTLY (see save_investigation_session):
      //   ON CONFLICT (token_id) DO UPDATE ... WHERE
      //     operations_used       <= p_max_operations AND
      //     results_used          <= p_max_results AND
      //     bytes_used            <= p_max_bytes AND
      //     sensitive_queries_used<= p_max_sensitive_queries
      // The comparison is against the EXISTING (stored) row. If any stored
      // counter already exceeds its limit the DO UPDATE is skipped and the
      // write is a no-op, so a late/replaying save cannot reset the counters.
      const existing = rows.find((r) => r.__table === 'investigation_sessions' && r.token_id === args.p_token_id);
      if (existing) {
        const guardHolds =
          Number(existing.operations_used) <= Number(args.p_max_operations) &&
          Number(existing.results_used) <= Number(args.p_max_results) &&
          Number(existing.bytes_used) <= Number(args.p_max_bytes) &&
          Number(existing.sensitive_queries_used) <= Number(args.p_max_sensitive_queries);
        if (!guardHolds) return Promise.resolve({ data: false, error: null });
        Object.assign(existing, {
          operations_used: args.p_operations_used,
          results_used: args.p_results_used,
          bytes_used: args.p_bytes_used,
          sensitive_queries_used: args.p_sensitive_queries_used,
          updated_at: args.p_updated_at,
        });
        return Promise.resolve({ data: true, error: null });
      }
      rows.push({
        __table: 'investigation_sessions',
        token_id: args.p_token_id,
        operations_used: args.p_operations_used,
        results_used: args.p_results_used,
        bytes_used: args.p_bytes_used,
        sensitive_queries_used: args.p_sensitive_queries_used,
        updated_at: args.p_updated_at,
      });
      return Promise.resolve({ data: true, error: null });
    },
  };

  return {
    client: client as SupabaseClient,
    calls,
    rows,
    setFail(v: boolean) {
      failNext = v;
    },
  };
}

describe('Supabase token store (offline, injected client)', () => {
  let fake: ReturnType<typeof fakeSupabase>;

  beforeEach(() => {
    fake = fakeSupabase();
    setTokenStoresForTesting(supabaseTokenStores(fake.client));
  });

  afterEach(() => {
    resetTokenStoresForTesting();
    vi.unstubAllEnvs();
  });

  it('create + validate round-trips through Supabase', async () => {
    const created = await createApiToken({ subjectId: 'cli-user', label: 'cli' });
    expect(created.token.startsWith('sntl_')).toBe(true);

    const row = fake.rows.find((r) => r.subject_id === 'cli-user');
    expect(row).toBeDefined();
    // The raw token is never sent to the database.
    expect(row!.token_hash).toBe(hashToken(created.token));
    expect(JSON.stringify(row)).not.toContain(created.token);

    const validated = await validateApiToken(created.token);
    expect(validated).toMatchObject({ subjectId: 'cli-user', scopes: ['consumer'] });
    expect(validated!.expiresAt).toBe(created.expiresAt);
  });

  it('lookup filters by the sha256 digest and never sends the raw token', async () => {
    const created = await createApiToken({ subjectId: 'cli-user' });
    fake.calls.length = 0;
    await validateApiToken(created.token);

    const eqCall = fake.calls.find((c) => c.op === 'eq' && c.column === 'token_hash');
    expect(eqCall).toBeDefined();
    expect(eqCall!.value).toBe(hashToken(created.token));
    expect(JSON.stringify(fake.calls)).not.toContain(created.token);
  });

  it('selects only non-secret columns (never token_hash)', async () => {
    const created = await createApiToken({ subjectId: 'cli-user' });
    fake.calls.length = 0;
    await validateApiToken(created.token);
    const selectCall = fake.calls.find((c) => c.op === 'select');
    expect(selectCall!.select).not.toContain('token_hash');
    expect(selectCall!.select).toContain('subject_id');
  });

  it('validates that the production backend is selected under VERCEL=1', async () => {
    vi.stubEnv('VERCEL', '1');
    expect(isProductionRuntime()).toBe(true);
  });

  it('an expired token is rejected', async () => {
    const created = await createApiToken({ subjectId: 'exp-user', expiresInDays: -1 });
    expect(await validateApiToken(created.token)).toBeNull();
  });

  it('revoke deletes the row; validation then fails closed', async () => {
    const created = await createApiToken({ subjectId: 'rev-user' });
    expect(await validateApiToken(created.token)).not.toBeNull();
    await revokeApiToken(created.id);
    expect(await validateApiToken(created.token)).toBeNull();
  });

  it('ownership-scoped delete cannot remove another subject token', async () => {
    const victim = await createApiToken({ subjectId: 'victim' });
    expect(await deleteApiTokenOwnedBy(victim.id, 'attacker')).toBe(false);
    expect(await validateApiToken(victim.token)).not.toBeNull();
    expect(await deleteApiTokenOwnedBy(victim.id, 'victim')).toBe(true);
    expect(await validateApiToken(victim.token)).toBeNull();
  });

  it('list and subject-scoped list never expose the hash or raw token', async () => {
    const a = await createApiToken({ subjectId: 'owner', label: 'own' });
    await createApiToken({ subjectId: 'other' });

    const all = await listApiTokens();
    expect(all).toHaveLength(2);
    for (const item of all) {
      expect(item).not.toHaveProperty('token');
      expect(item).not.toHaveProperty('tokenHash');
      expect(item).not.toHaveProperty('token_hash');
    }
    const serialized = JSON.stringify(all);
    expect(serialized).not.toContain(a.token);
    expect(serialized).not.toContain(hashToken(a.token));

    const mine = await listApiTokensForSubject('owner');
    expect(mine).toHaveLength(1);
    expect(mine[0]!.id).toBe(a.id);
    expect(await listApiTokensForSubject('')).toEqual([]);
  });

  it('scopes round-trip as a native array through PostgREST', async () => {
    const created = await createApiToken({ subjectId: 'scoped', scopes: ['scan', 'lookup'] });
    expect(await validateApiToken(created.token)).toMatchObject({ scopes: ['scan', 'lookup'] });
  });

  it('FAILS CLOSED when Supabase is unreachable — 503, never an authorization', async () => {
    const created = await createApiToken({ subjectId: 'cli-user' });
    fake.setFail(true);

    const resolution = await resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken: created.token });
    expect(resolution).toEqual({
      ok: false,
      status: 503,
      error: 'Authentication backend unavailable.',
    });
    // A bad credential during an outage is still 503, never a silent pass.
    const bad = await resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken: 'sntl_nope' });
    expect(bad.ok).toBe(false);
  });

  it('a session user still authenticates during a token-store outage', async () => {
    fake.setFail(true);
    const ok = await resolveIntelligenceCallerSafe({ sessionUser: { id: 'web-user' }, bearerToken: null });
    expect(ok).toEqual({ ok: true, caller: { subjectId: 'web-user', mode: 'session' } });
  });
});

describe('Supabase investigation session store (offline)', () => {
  let fake: ReturnType<typeof fakeSupabase>;

  beforeEach(() => {
    fake = fakeSupabase();
    setTokenStoresForTesting(supabaseTokenStores(fake.client));
  });

  afterEach(() => {
    resetTokenStoresForTesting();
  });

  it('persists counters across requests via the atomic RPC', async () => {
    const budget = createSessionBudget();
    budget.operationsUsed = 2;
    budget.resultsUsed = 5;
    budget.bytesUsed = 1024;
    budget.sensitiveQueriesUsed = 1;
    await saveInvestigationSession('tok-abc', budget);

    const rpcCall = fake.calls.find((c) => c.op === 'rpc');
    expect(rpcCall).toBeDefined();
    const rpcArgs = rpcCall?.args ?? {};
    expect(rpcArgs.p_token_id).toBe('tok-abc');
    // Limits travel with every write so the DB guard cannot drift from code.
    expect(rpcArgs.p_max_operations).toBeDefined();
    expect(rpcArgs.p_max_sensitive_queries).toBeDefined();

    const reloaded = await loadOrCreateInvestigationSession('tok-abc');
    expect(reloaded.operationsUsed).toBe(2);
    expect(reloaded.resultsUsed).toBe(5);
    expect(reloaded.bytesUsed).toBe(1024);
    expect(reloaded.sensitiveQueriesUsed).toBe(1);
  });

  it('an unknown token id gets a fresh budget', async () => {
    const budget = await loadOrCreateInvestigationSession('never-seen');
    expect(budget.operationsUsed).toBe(0);
    expect(budget.resultsUsed).toBe(0);
    expect(budget.maxOperations).toBeGreaterThan(0);
  });

  it('the ledger is keyed by token id — two tokens never share a budget', async () => {
    const a = createSessionBudget();
    a.operationsUsed = 3;
    await saveInvestigationSession('tok-A', a);

    const b = await loadOrCreateInvestigationSession('tok-B');
    expect(b.operationsUsed).toBe(0);

    const reloadedA = await loadOrCreateInvestigationSession('tok-A');
    expect(reloadedA.operationsUsed).toBe(3);
  });

  it('a late save cannot walk an at-limit ledger back into budget', async () => {
    // Seed a row whose sensitive counter is ALREADY OVER the limit
    // (DEFAULT_SESSION_LIMITS.maxSensitiveQueries is 10, so 11 is past it).
    // The SQL guard compares stored_counters <= limits, so this write must be
    // dropped rather than allowed to overwrite the counters with zeroes.
    fake.rows.push({
      __table: 'investigation_sessions',
      token_id: 'tok-exhausted',
      operations_used: 1,
      results_used: 1,
      bytes_used: 1,
      sensitive_queries_used: 11,
      updated_at: 1,
    });

    const replay = createSessionBudget();
    replay.operationsUsed = 1;
    replay.resultsUsed = 1;
    replay.bytesUsed = 1;
    replay.sensitiveQueriesUsed = 0; // a replay trying to reset the counter
    await saveInvestigationSession('tok-exhausted', replay);

    const stored = fake.rows.find((r) => r.token_id === 'tok-exhausted');
    expect(stored!.sensitive_queries_used).toBe(11);
    expect(stored!.operations_used).toBe(1);
  });

  it('the guard lets a normal in-budget write through', async () => {
    // Counter exactly AT the limit is still within budget (<=), so the write
    // must persist. This pins the boundary so the guard cannot be over-tight.
    fake.rows.push({
      __table: 'investigation_sessions',
      token_id: 'tok-at-limit',
      operations_used: 1,
      results_used: 1,
      bytes_used: 1,
      sensitive_queries_used: 10,
      updated_at: 1,
    });

    const budget = createSessionBudget();
    budget.operationsUsed = 2;
    budget.resultsUsed = 2;
    budget.bytesUsed = 2;
    budget.sensitiveQueriesUsed = 10;
    await saveInvestigationSession('tok-at-limit', budget);

    const stored = fake.rows.find((r) => r.token_id === 'tok-at-limit');
    expect(stored!.operations_used).toBe(2);
    expect(stored!.sensitive_queries_used).toBe(10);
  });

  it('a revoked token leaves the ledger inert (the auth authority rejects it first)', async () => {
    fake = fakeSupabase([
      {
        __table: 'api_tokens',
        id: 'tok-revoked',
        subject_id: 'victim',
        token_hash: hashToken('sntl_revoked'),
        label: null,
        scopes: ['consumer'],
        expires_at: Date.now() + 60_000,
        created_at: Date.now(),
        last_used_at: null,
      },
    ]);
    setTokenStoresForTesting(supabaseTokenStores(fake.client));

    expect(await validateApiToken('sntl_revoked')).not.toBeNull();
    await saveInvestigationSession('tok-revoked', createSessionBudget());

    await revokeApiToken('tok-revoked');

    // Token gone => no authorization, regardless of the surviving ledger row.
    expect(await validateApiToken('sntl_revoked')).toBeNull();
    const resolution = await resolveIntelligenceCallerSafe({ sessionUser: null, bearerToken: 'sntl_revoked' });
    expect(resolution).toEqual({ ok: false, status: 401, error: 'Invalid or expired API token.' });
  });

  it('a session outage surfaces as an error, never a silent zero budget', async () => {
    fake.setFail(true);
    await expect(loadOrCreateInvestigationSession('tok-x')).rejects.toThrow(/token-store/);
  });
});
