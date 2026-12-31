import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';

const mockGetUser = vi.fn();
const mockSessionFrom = vi.fn();
const mockAdminFrom = vi.fn();
const mockRpc = vi.fn();
const mockResolveCaller = vi.fn();
const mockGetGroupAccess = vi.fn();
const mockResolveGroupContext = vi.fn();
const mockRecordActivity = vi.fn();
const mockReserveScanQuota = vi.fn();
const mockResolveBilling = vi.fn();
const mockRateLimit = vi.fn();

vi.mock('@/utils/supabase/server', () => ({
  createClient: async () => ({
    auth: { getUser: () => mockGetUser() },
    from: (table: string) => mockSessionFrom(table),
  }),
}));

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: () => ({
    from: (table: string) => mockAdminFrom(table),
    rpc: (...args: unknown[]) => mockRpc(...args),
  }),
}));

vi.mock('@/lib/auth/api-tokens', () => ({
  validateApiToken: vi.fn(async () => null),
}));

vi.mock('@/lib/auth/intelligence-auth', () => ({
  resolveIntelligenceCallerSafe: (...args: unknown[]) => mockResolveCaller(...args),
}));

vi.mock('@/lib/groups/service', () => ({
  getGroupAccess: (...args: unknown[]) => mockGetGroupAccess(...args),
  resolveGroupIntegrationContext: (...args: unknown[]) => mockResolveGroupContext(...args),
}));

vi.mock('@/lib/scanner/repository-scan-rate-limit', () => ({
  checkRepositoryScanRateLimit: (...args: unknown[]) => mockRateLimit(...args),
}));

vi.mock('@/lib/groups/billing-context', () => ({
  resolveScanBillingContext: (...args: unknown[]) => mockResolveBilling(...args),
}));

vi.mock('@/lib/scan-quota', () => ({
  reserveScanQuota: (...args: unknown[]) => mockReserveScanQuota(...args),
}));

vi.mock('@/lib/machine-activity', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/machine-activity')>();
  return {
    ...actual,
    recordMachineActivity: (...args: unknown[]) => mockRecordActivity(...args),
  };
});

import { POST as ingestLocalScan } from '@/app/api/integrations/local-scans/route';
import { POST as reserveLocalScan } from '@/app/api/integrations/local-scans/reservations/route';
import { POST as settleLocalScan } from '@/app/api/integrations/local-scans/reservations/[reservationId]/settle/route';
import { GET as getEventHistory } from '@/app/api/events/history/route';

const GROUP_UUID = '11111111-1111-4111-8111-111111111111';
const REPO_UUID = '22222222-2222-4222-8222-222222222222';
const RESERVATION_UUID = '33333333-3333-4333-8333-333333333333';

function makeChain(result: { data?: unknown; error?: unknown } | (() => { data?: unknown; error?: unknown })) {
  const calls: Array<[string, ...unknown[]]> = [];
  const resolveResult = () => Promise.resolve(typeof result === 'function' ? result() : result);
  const chain: Record<string, unknown> = {
    __calls: calls,
    select: (...a: unknown[]) => { calls.push(['select', ...a]); return chain; },
    eq: (...a: unknown[]) => { calls.push(['eq', ...a]); return chain; },
    gte: (...a: unknown[]) => { calls.push(['gte', ...a]); return chain; },
    lte: (...a: unknown[]) => { calls.push(['lte', ...a]); return chain; },
    or: (...a: unknown[]) => { calls.push(['or', ...a]); return chain; },
    order: (...a: unknown[]) => { calls.push(['order', ...a]); return chain; },
    limit: (...a: unknown[]) => { calls.push(['limit', ...a]); return resolveResult(); },
    maybeSingle: (...a: unknown[]) => { calls.push(['maybeSingle', ...a]); return resolveResult(); },
    then: (onF: (v: unknown) => unknown, onR?: (e: unknown) => unknown) => resolveResult().then(onF, onR),
  };
  return chain as Record<string, unknown> & { __calls: Array<[string, ...unknown[]]> };
}

beforeEach(() => {
  vi.resetAllMocks();
  mockGetUser.mockResolvedValue({ data: { user: null }, error: null });
  mockResolveCaller.mockImplementation(async ({ sessionUser, bearerToken }: { sessionUser?: { id: string } | null; bearerToken?: string | null }) => {
    if (bearerToken) return { ok: false, status: 401, error: 'Invalid token' };
    if (sessionUser?.id) return { ok: true, caller: { mode: 'session', subjectId: sessionUser.id, scopes: ['consumer'] } };
    return { ok: false, status: 401, error: 'Unauthorized' };
  });
  mockGetGroupAccess.mockResolvedValue(null);
  mockRecordActivity.mockResolvedValue({ recorded: true, backend: 'supabase' });
  mockRateLimit.mockResolvedValue({ allowed: true });
  mockReserveScanQuota.mockResolvedValue({
    allowed: true,
    reservationId: RESERVATION_UUID,
    state: 'RESERVED',
    reused: false,
    used: 1,
    limit: 10000,
  });
  mockResolveBilling.mockResolvedValue({
    ok: true,
    context: {
      billingOwnerId: 'billing-owner',
      actorUserId: 'member-actor',
      plan: 'PRO',
      groupId: GROUP_UUID,
      repositoryId: REPO_UUID,
    },
  });
  mockResolveGroupContext.mockResolvedValue({
    ok: true,
    actor_user_id: 'member-actor',
    group_id: GROUP_UUID,
    billing_owner_id: 'billing-owner',
  });
  mockAdminFrom.mockImplementation((table: string) => {
    if (table === 'repositories') {
      return makeChain({ data: { github_full_name: 'acme/widget' }, error: null });
    }
    return makeChain({ data: [], error: null });
  });
});

describe('POST /api/integrations/local-scans (offline local scan ingest)', () => {
  it('rejects unauthenticated requests with 401 and never records', async () => {
    const res = await ingestLocalScan(
      new NextRequest('http://localhost/api/integrations/local-scans', {
        method: 'POST',
        body: JSON.stringify({ repositoryFullName: 'acme/widget' }),
      }),
    );
    expect(res.status).toBe(401);
    expect(mockRecordActivity).not.toHaveBeenCalled();
  });

  it('records machine telemetry with actor identity from token (ignores body user_id)', async () => {
    mockResolveCaller.mockResolvedValue({
      ok: true,
      caller: { mode: 'token', subjectId: 'token-subject-1', scopes: ['scan'] },
    });
    const res = await ingestLocalScan(
      new NextRequest('http://localhost/api/integrations/local-scans', {
        method: 'POST',
        headers: {
          authorization: 'Bearer sntl_valid',
          'x-sentinel-machine-name': 'cli-laptop-07',
          'x-sentinel-module': 'cli',
          'x-forwarded-for': '203.0.113.99',
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          user_id: 'attacker-id',
          repositoryFullName: 'acme/widget',
          findings: { critical: 1, high: 2 },
          verdict: 'BLOCK',
        }),
      }),
    );
    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json).toMatchObject({ recorded: true, machine_name: 'cli-laptop-07', module: 'cli' });
    expect(mockRecordActivity).toHaveBeenCalledTimes(1);
    const input = mockRecordActivity.mock.calls[0][0] as Record<string, unknown>;
    expect(input.userId).toBe('token-subject-1');
    expect(input.machine).toMatchObject({ machineName: 'cli-laptop-07', module: 'cli' });
    expect(input.resource).toBe('acme/widget');
  });

  it('rejects token with only events:read scope with 403', async () => {
    mockResolveCaller.mockResolvedValue({
      ok: true,
      caller: { mode: 'token', subjectId: 'token-subject-2', scopes: ['events:read'] },
    });
    const res = await ingestLocalScan(
      new NextRequest('http://localhost/api/integrations/local-scans', {
        method: 'POST',
        headers: { authorization: 'Bearer sntl_readonly' },
        body: JSON.stringify({ repositoryFullName: 'acme/widget' }),
      }),
    );
    expect(res.status).toBe(403);
    expect(mockRecordActivity).not.toHaveBeenCalled();
  });

  it('returns 503 when persistence reports not recorded (never fakes success)', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'cookie-user-1' } }, error: null });
    mockRecordActivity.mockResolvedValue({ recorded: false, backend: 'none' });
    const res = await ingestLocalScan(
      new NextRequest('http://localhost/api/integrations/local-scans', {
        method: 'POST',
        body: JSON.stringify({ repositoryFullName: 'acme/widget' }),
      }),
    );
    expect(res.status).toBe(503);
  });

  it('authorizes body group_id via getGroupAccess and scopes event to group', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'group-member-1' } }, error: null });
    mockGetGroupAccess.mockResolvedValueOnce(null);
    const denied = await ingestLocalScan(
      new NextRequest('http://localhost/api/integrations/local-scans', {
        method: 'POST',
        body: JSON.stringify({ repositoryFullName: 'acme/widget', group_id: GROUP_UUID }),
      }),
    );
    expect(denied.status).toBe(404);

    mockGetGroupAccess.mockResolvedValueOnce({ role: 'MEMBER', permissions: ['VIEW_ACTIVITY'] });
    const allowed = await ingestLocalScan(
      new NextRequest('http://localhost/api/integrations/local-scans', {
        method: 'POST',
        body: JSON.stringify({ repositoryFullName: 'acme/widget', group_id: GROUP_UUID }),
      }),
    );
    expect(allowed.status).toBe(201);
    expect((mockRecordActivity.mock.calls.at(-1)?.[0] as Record<string, unknown>).groupId).toBe(GROUP_UUID);
  });
});

describe('local scan reservations and settlement machine tracking', () => {
  const groupHeaders = {
    'x-sentinel-group-key': 'gk_test',
    'x-sentinel-member-key': 'mk_test',
    'x-sentinel-repository-id': REPO_UUID,
    'idempotency-key': 'idem-test-key-123456',
    'x-sentinel-machine-name': 'oracle-daemon-03',
    'x-sentinel-module': 'oracle',
    'content-type': 'application/json',
  };

  it('reservations record machine activity tied to group actor', async () => {
    const res = await reserveLocalScan(
      new NextRequest('http://localhost/api/integrations/local-scans/reservations', {
        method: 'POST',
        headers: groupHeaders,
        body: JSON.stringify({ repositoryFullName: 'acme/widget' }),
      }),
    );
    expect(res.status).toBe(201);
    expect(mockRecordActivity).toHaveBeenCalledTimes(1);
    const input = mockRecordActivity.mock.calls[0][0] as Record<string, unknown>;
    expect(input.userId).toBe('member-actor');
    expect(input.groupId).toBe(GROUP_UUID);
    expect(input.eventType).toBe('scan.local.reserve');
    expect((input.machine as Record<string, unknown>).machineName).toBe('oracle-daemon-03');
  });

  it('settle passes machine identity in RPC metadata and records scan.local.settle', async () => {
    mockRpc.mockResolvedValue({ data: { ok: true, state: 'SETTLED', idempotent: false }, error: null });
    const res = await settleLocalScan(
      new NextRequest(`http://localhost/api/integrations/local-scans/reservations/${RESERVATION_UUID}/settle`, {
        method: 'POST',
        headers: groupHeaders,
        body: JSON.stringify({
          status: 'COMPLETED',
          executionId: 'exec-123',
          findings: { critical: 1, high: 0, medium: 2, low: 3 },
        }),
      }),
      { params: Promise.resolve({ reservationId: RESERVATION_UUID }) },
    );
    expect(res.status).toBe(200);
    const rpcArgs = mockRpc.mock.calls[0][1] as { p_metadata: Record<string, unknown> };
    expect(rpcArgs.p_metadata).toMatchObject({
      machine_name: 'oracle-daemon-03',
      module: 'oracle',
      execution_id: 'exec-123',
    });
    const activity = mockRecordActivity.mock.calls[0][0] as Record<string, unknown>;
    expect(activity.eventType).toBe('scan.local.settle');
    expect(activity.userId).toBe('member-actor');
  });
});

describe('GET /api/events/history group_id scoping, filters and pre-migration fallback', () => {
  it('enforces group membership and VIEW_ACTIVITY permission before querying group events', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'user-alpha' } }, error: null });
    const sessionChains: Array<Record<string, unknown>> = [];
    mockSessionFrom.mockImplementation((table: string) => {
      const c = makeChain({ data: [{ id: 'ev1', user_id: 'user-beta', machine_name: 'peer-box' }], error: null });
      (c as Record<string, unknown>).__table = table;
      sessionChains.push(c as never);
      return c;
    });
    mockAdminFrom.mockImplementation(() => makeChain({ data: [{ id: 'ev-group', machine_name: 'peer-box' }], error: null }));

    mockGetGroupAccess.mockResolvedValueOnce(null);
    const forbidden = await getEventHistory(
      new NextRequest(`http://localhost/api/events/history?group_id=${GROUP_UUID}`),
    );
    expect(forbidden.status).toBe(404);
    expect(mockGetGroupAccess).toHaveBeenCalledWith('user-alpha', GROUP_UUID, 'VIEW_ACTIVITY');

    mockGetGroupAccess.mockResolvedValueOnce({ role: 'MEMBER', permissions: ['VIEW_ACTIVITY'] });
    const allowed = await getEventHistory(
      new NextRequest(`http://localhost/api/events/history?group_id=${GROUP_UUID}`),
    );
    expect(allowed.status).toBe(200);
    const body = await allowed.json();
    expect(body.events).toHaveLength(1);
    expect(body.group_id).toBe(GROUP_UUID);
  });

  it('rejects malformed group_id with 400', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'user-alpha' } }, error: null });
    const res = await getEventHistory(new NextRequest('http://localhost/api/events/history?group_id=not-a-uuid'));
    expect(res.status).toBe(400);
  });

  it('queries machine_activity_events with filters BEFORE limit and falls back to usage_logs pre-migration', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'user-alpha' } }, error: null });
    const sessionChains: Array<{ table: string; calls: Array<[string, ...unknown[]]> }> = [];
    let activityCalled = false;

    mockSessionFrom.mockImplementation((table: string) => {
      const chain = makeChain({ data: [{ id: 'legacy-1', machine_name: 'old-box' }], error: null });
      if (table === 'machine_activity_events') {
        activityCalled = true;
        const missing = makeChain({ data: null, error: { code: '42P01', message: 'relation "public.machine_activity_events" does not exist' } });
        sessionChains.push({ table, calls: missing.__calls });
        return missing;
      }
      sessionChains.push({ table, calls: chain.__calls });
      return chain;
    });

    const res = await getEventHistory(
      new NextRequest('http://localhost/api/events/history?machine=old-box&module=cli&limit=25'),
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.events).toEqual([{ id: 'legacy-1', machine_name: 'old-box' }]);
    expect(activityCalled).toBe(true);
    expect(sessionChains.map((c) => c.table)).toEqual(['machine_activity_events', 'usage_logs']);

    const legacyCalls = sessionChains[1].calls.map((c) => c[0]);
    const limitIndex = legacyCalls.lastIndexOf('limit');
    expect(limitIndex).toBeGreaterThan(0);
    for (const op of ['eq', 'order']) {
      const idx = legacyCalls.indexOf(op);
      expect(idx).toBeLessThan(limitIndex);
    }
  });
});
