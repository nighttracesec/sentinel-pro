import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type { NextRequest } from 'next/server';

const mocks = vi.hoisted(() => ({
  createClient: vi.fn(),
  createAuditLog: vi.fn(),
  sendAlert: vi.fn(),
  getDb: vi.fn(),
  fetchWithTimeout: vi.fn(),
  updateUserById: vi.fn(),
}));

vi.mock('@supabase/supabase-js', () => ({
  createClient: mocks.createClient,
}));

vi.mock('@/lib/audit', () => ({
  createAuditLog: mocks.createAuditLog,
}));

vi.mock('@/lib/notifier', () => ({
  sendAlert: mocks.sendAlert,
}));

vi.mock('@/lib/local-db', () => ({
  getDb: mocks.getDb,
}));

vi.mock('@/lib/http', () => ({
  fetchWithTimeout: mocks.fetchWithTimeout,
  getPayPalApiUrl: () => 'https://api-m.sandbox.paypal.com',
}));

import { GET } from '@/app/api/cron/subscription-reconciliation/route';

type Profile = Record<string, unknown> & {
  id: string;
  tier: string;
  scheduled_tier: string | null;
  subscription_end: string | null;
  paypal_subscription_id: string | null;
};

function makeAdmin(profiles: Profile[], ledger: Record<string, unknown>[]) {
  return {
    from: (table: string) => {
      void table;
      const state: { filter?: { col: string; val: unknown } } = {};
      const chain = {
        select: () => chain,
        neq: (col: string, val: unknown) => {
          state.filter = { col, val };
          return chain;
        },
        update: (vals: Record<string, unknown>) => {
          const applyTo = (p: Profile | undefined) => {
            if (p) Object.assign(p, vals);
            return Promise.resolve({ data: null, error: null });
          };
          return {
            eq: async (col: string, val: unknown) => applyTo(profiles.find(r => r[col] === val)),
            in: async (col: string, valsArr: unknown[]) => {
              for (const v of valsArr) {
                const p = profiles.find(r => r[col] === v);
                if (p) Object.assign(p, vals);
              }
              return { data: null, error: null };
            },
          };
        },
        insert: async (vals: Record<string, unknown>) => {
          ledger.push(vals);
          return { data: null, error: null };
        },
        then(resolve: (v: unknown) => unknown) {
          let data = profiles;
          if (state.filter) {
            data = profiles.filter(r => r[state.filter!.col] !== state.filter!.val);
          }
          return Promise.resolve({ data, error: null }).then(resolve);
        },
      };
      return chain;
    },
    auth: { admin: { updateUserById: mocks.updateUserById } },
    rpc: async (fn: string) => {
      if (fn === 'acquire_cron_lock') return { data: 'run-id-1', error: null };
      return { data: null, error: null };
    },
  };
}

function makeRequest(auth?: string): NextRequest {
  return {
    headers: {
      get: (k: string) => (k === 'authorization' && auth ? auth : null),
    },
  } as unknown as NextRequest;
}

function okJson(body: unknown) {
  return { ok: true, json: async () => body } as Response;
}

const ENV_BACKUP: Record<string, string | undefined> = {};

describe('subscription reconciliation cron', () => {
  let profiles: Profile[];
  let ledger: Record<string, unknown>[];
  let admin: ReturnType<typeof makeAdmin>;

  beforeEach(() => {
    for (const k of [
      'CRON_SECRET', 'NEXT_PUBLIC_SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY',
      'NEXT_PUBLIC_PAYPAL_CLIENT_ID', 'PAYPAL_CLIENT_SECRET',
    ]) {
      ENV_BACKUP[k] = process.env[k];
    }
    process.env.CRON_SECRET = 'test-secret';
    process.env.NEXT_PUBLIC_SUPABASE_URL = 'http://supabase.test';
    process.env.SUPABASE_SERVICE_ROLE_KEY = 'svc-key';
    process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID = 'client-id';
    process.env.PAYPAL_CLIENT_SECRET = 'client-secret';

    const past = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();

    profiles = [
      { id: 'active-user', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: future, paypal_subscription_id: 'sub-active' },
      { id: 'cancelled-user', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: null, paypal_subscription_id: 'sub-cancelled' },
      { id: 'expired-no-sub', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: past, paypal_subscription_id: null },
      { id: 'healthy-no-sub', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: future, paypal_subscription_id: null },
      { id: 'admin-grant', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: null, paypal_subscription_id: null },
      { id: 'scheduled-lapsed', tier: 'ENTERPRISE', scheduled_tier: 'FREE', subscription_end: past, paypal_subscription_id: null },
      { id: 'scheduled-future', tier: 'ENTERPRISE', scheduled_tier: 'FREE', subscription_end: future, paypal_subscription_id: null },
      { id: 'scheduled-lapsed-paypal-active', tier: 'ENTERPRISE', scheduled_tier: 'FREE', subscription_end: past, paypal_subscription_id: 'sub-active' },
      { id: 'unknown-status', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: null, paypal_subscription_id: 'sub-unknown' },
    ];

    ledger = [];

    admin = makeAdmin(profiles, ledger);
    mocks.createClient.mockReturnValue(admin);
    mocks.createAuditLog.mockReset().mockResolvedValue({ success: true });
    mocks.sendAlert.mockReset();
    mocks.updateUserById.mockReset().mockResolvedValue({ data: null, error: null });
    mocks.getDb.mockReset().mockReturnValue({
      prepare: () => ({ run: () => ({ changes: 1 }) }),
    });
    mocks.fetchWithTimeout.mockImplementation(async (url: string) => {
      if (url.includes('/v1/oauth2/token')) {
        return okJson({ access_token: 'tok' });
      }
      if (url.includes('sub-active')) return okJson({ status: 'ACTIVE' });
      if (url.includes('sub-cancelled')) return okJson({ status: 'CANCELLED' });
      if (url.includes('sub-unknown')) return { ok: false, json: async () => ({}) } as Response;
      throw new Error('unexpected url ' + url);
    });
  });

  afterEach(() => {
    for (const [k, v] of Object.entries(ENV_BACKUP)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it('rejects requests without the CRON secret', async () => {
    const res = await GET(makeRequest());
    expect(res.status).toBe(401);
  });

  it('rejects when CRON_SECRET is not configured', async () => {
    delete process.env.CRON_SECRET;
    const res = await GET(makeRequest('Bearer test-secret'));
    expect(res.status).toBe(500);
  });

  it('downgrades stale paid tiers and verifies live PayPal status', async () => {
    const res = await GET(makeRequest('Bearer test-secret'));
    expect(res.status).toBe(200);
    const body = await res.json();

    expect(body.downgraded).toBe(3);
    expect(body.unchecked).toBe(1);
    expect(body.errors).toEqual(['PayPal status unknown for user unknown-...']);

    expect(profiles.find(p => p.id === 'cancelled-user')!.tier).toBe('FREE');
    expect(profiles.find(p => p.id === 'expired-no-sub')!.tier).toBe('FREE');
    expect(profiles.find(p => p.id === 'scheduled-lapsed')!.tier).toBe('FREE');

    // Kept
    expect(profiles.find(p => p.id === 'active-user')!.tier).toBe('ENTERPRISE');
    expect(profiles.find(p => p.id === 'healthy-no-sub')!.tier).toBe('ENTERPRISE');
    expect(profiles.find(p => p.id === 'admin-grant')!.tier).toBe('ENTERPRISE');
    expect(profiles.find(p => p.id === 'scheduled-future')!.tier).toBe('ENTERPRISE');
    expect(profiles.find(p => p.id === 'scheduled-lapsed-paypal-active')!.tier).toBe('ENTERPRISE');
    expect(profiles.find(p => p.id === 'unknown-status')!.tier).toBe('ENTERPRISE');
  });

  it('does NOT downgrade a lapsed scheduled_tier when the live PayPal subscription is ACTIVE', async () => {
    const res = await GET(makeRequest('Bearer test-secret'));
    expect(res.status).toBe(200);
    const body = await res.json();

    expect(profiles.find(p => p.id === 'scheduled-lapsed-paypal-active')!.tier).toBe('ENTERPRISE');
    expect(body.downgraded).toBe(3);
    expect(body.verifiedHealthy).toBeGreaterThanOrEqual(5);
    expect(mocks.createAuditLog).not.toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ user_id: 'scheduled-lapsed-paypal-active' }),
    );
  });

  it('audits every downgrade and mirrors to local SQLite', async () => {
    await GET(makeRequest('Bearer test-secret'));
    expect(mocks.createAuditLog).toHaveBeenCalledTimes(3);
    expect(mocks.createAuditLog).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ action: 'RECON_DOWNGRADE', resource_type: 'BILLING' }),
    );
    expect(mocks.updateUserById).not.toHaveBeenCalled();
    expect(mocks.getDb).toHaveBeenCalled();
  });

  it('writes an append-only billing_events ledger row for every downgrade', async () => {
    await GET(makeRequest('Bearer test-secret'));

    expect(ledger).toHaveLength(3);
    const rows = ledger.filter(r => r.event === 'DOWNGRADE' && r.origin === 'cron');
    expect(rows).toHaveLength(3);
    expect(rows.map(r => r.user_id).sort()).toEqual(
      ['cancelled-user', 'expired-no-sub', 'scheduled-lapsed'],
    );
    for (const row of rows) {
      expect(row).toMatchObject({ from_tier: 'ENTERPRISE', to_tier: 'FREE', event_version: 1 });
      expect(typeof row.reason).toBe('string');
    }
  });

  it('keeps profiles whose PayPal subscription is still ACTIVE', async () => {
    await GET(makeRequest('Bearer test-secret'));
    const active = profiles.find(p => p.id === 'active-user')!;
    expect(active.tier).toBe('ENTERPRISE');
    expect(mocks.createAuditLog).not.toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ user_id: 'active-user' }),
    );
  });

  it('R1: a PayPal failure is unchecked, never stamped, and the run reports failure', async () => {
    profiles = [
      { id: 'healthy', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: null, paypal_subscription_id: 'sub-active' },
      { id: 'network-error', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: null, paypal_subscription_id: 'sub-network' },
    ];
    mocks.fetchWithTimeout.mockImplementation(async (url: string) => {
      if (url.includes('/v1/oauth2/token')) return okJson({ access_token: 'tok' });
      if (url.includes('sub-active')) return okJson({ status: 'ACTIVE' });
      throw new Error('ECONNRESET');
    });
    admin = makeAdmin(profiles, ledger);
    mocks.createClient.mockReturnValue(admin);

    const res = await GET(makeRequest('Bearer test-secret'));
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.verifiedHealthy).toBe(1);
    expect(body.unchecked).toBe(1);
    expect(body.downgraded).toBe(0);
    expect(body.success).toBe(false);
    expect(body.errors).toContain('PayPal check failed for user network-...');

    expect(profiles.find(p => p.id === 'healthy')!.last_reconciled_at).toBeDefined();
    expect(profiles.find(p => p.id === 'network-error')!.last_reconciled_at).toBeUndefined();
  });

  it('R1: a healthy ACTIVE profile is verified, stamped, and the run reports success', async () => {
    profiles = [
      { id: 'healthy', tier: 'ENTERPRISE', scheduled_tier: null, subscription_end: null, paypal_subscription_id: 'sub-active' },
    ];
    mocks.fetchWithTimeout.mockImplementation(async (url: string) => {
      if (url.includes('/v1/oauth2/token')) return okJson({ access_token: 'tok' });
      if (url.includes('sub-active')) return okJson({ status: 'ACTIVE' });
      throw new Error('unexpected url ' + url);
    });
    admin = makeAdmin(profiles, ledger);
    mocks.createClient.mockReturnValue(admin);

    const res = await GET(makeRequest('Bearer test-secret'));
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.verifiedHealthy).toBe(1);
    expect(body.unchecked).toBe(0);
    expect(body.success).toBe(true);
    expect(profiles.find(p => p.id === 'healthy')!.last_reconciled_at).toBeDefined();
  });

  it('R4: success is false when the run had errors (partial failure)', async () => {
    const res = await GET(makeRequest('Bearer test-secret'));
    const body = await res.json();

    expect(res.status).toBe(200);
    expect(body.errors.length).toBeGreaterThan(0);
    expect(body.success).toBe(false);
  });

  it('R1: last_reconciled_at is stamped only for successfully reconciled profiles', async () => {
    await GET(makeRequest('Bearer test-secret'));

    expect(profiles.find(p => p.id === 'active-user')!.last_reconciled_at).toBeDefined();
    expect(profiles.find(p => p.id === 'cancelled-user')!.last_reconciled_at).toBeDefined();
    expect(profiles.find(p => p.id === 'unknown-status')!.last_reconciled_at).toBeUndefined();
  });
});
