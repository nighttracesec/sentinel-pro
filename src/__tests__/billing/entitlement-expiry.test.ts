/**
 * D1 — Entitlement expiry (trust quality battery, priority #1)
 *
 * The intelligence gate reads ONLY `profiles.tier`; entitlement expiry is
 * event-driven (PayPal webhook) with a 4h reconciliation cron as backstop that
 * is FAIL-OPEN on PayPal/network errors. This suite closes the stale-tier
 * window at request time: a profile whose `subscription_end` has passed is
 * treated as expired UNLESS a PayPal subscription is tracked (PayPal remains
 * the authority — a stale local end must never cut off an ACTIVE subscriber)
 * or `subscription_end` is null (admin grant). A corrupt/unparseable
 * `subscription_end` is FAIL-CLOSED (treated as expired) when no PayPal is
 * tracked — a bad timestamp must never produce GRANTED.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  getSupabaseAdmin: vi.fn(),
  getDb: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: mocks.getSupabaseAdmin,
}));

vi.mock('@/lib/local-db', () => ({
  getDb: mocks.getDb,
}));

import { getEffectivePlan, isEntitlementExpired } from '@/lib/plan-gate';
import { getProfileEntitlement } from '@/lib/db/stores/profile-store';

// NOTE: @/lib/db.getAdmin() caches the Supabase client module-level, so the
// fake client must read a MUTABLE variable at call time, not a per-test value.
let currentSupabase: Record<string, unknown> | null | undefined;
let supabaseThrows = false;
let currentSqlite: Record<string, unknown> | undefined;

function makeSupabaseClient() {
  return {
    from: (table: string) => {
      void table;
      const chain = {
        select: () => chain,
        eq: () => chain,
        maybeSingle: async () => {
          if (supabaseThrows) throw new Error('supabase down');
          return { data: currentSupabase ?? null, error: null };
        },
      };
      return chain;
    },
  };
}

function makeSqliteClient() {
  return {
    prepare: () => ({
      get: () => currentSqlite,
    }),
  };
}

const ENV_BACKUP: Record<string, string | undefined> = {};

describe('isEntitlementExpired (pure rule)', () => {
  it('expired when subscription_end is set, past, and no PayPal tracked', () => {
    expect(
      isEntitlementExpired({
        subscriptionEnd: new Date(Date.now() - 60_000).toISOString(),
        paypalSubscriptionId: null,
      }),
    ).toBe(true);
  });

  it('not expired when subscription_end is in the future', () => {
    expect(
      isEntitlementExpired({
        subscriptionEnd: new Date(Date.now() + 3_600_000).toISOString(),
        paypalSubscriptionId: null,
      }),
    ).toBe(false);
  });

  it('not expired for an admin grant (subscription_end null)', () => {
    expect(
      isEntitlementExpired({
        subscriptionEnd: null,
        paypalSubscriptionId: null,
      }),
    ).toBe(false);
  });

  it('not expired for a PayPal-tracked profile even with a past subscription_end', () => {
    expect(
      isEntitlementExpired({
        subscriptionEnd: new Date(Date.now() - 3_600_000).toISOString(),
        paypalSubscriptionId: 'sub-123',
      }),
    ).toBe(false);
  });

  it('boundary: subscription_end exactly now is expired (inclusive)', () => {
    expect(
      isEntitlementExpired({
        subscriptionEnd: new Date(Date.now()).toISOString(),
        paypalSubscriptionId: null,
      }),
    ).toBe(true);
  });

  it('FAIL-CLOSED: an invalid subscription_end (unparseable) with no PayPal is expired (deny)', () => {
    expect(
      isEntitlementExpired({
        subscriptionEnd: 'not-a-date',
        paypalSubscriptionId: null,
      }),
    ).toBe(true);
    expect(
      isEntitlementExpired({
        subscriptionEnd: '',
        paypalSubscriptionId: null,
      }),
    ).toBe(true);
  });

  it('an invalid subscription_end with a PayPal subscription is NOT expired (PayPal is the authority)', () => {
    expect(
      isEntitlementExpired({
        subscriptionEnd: 'garbage-timestamp',
        paypalSubscriptionId: 'sub-123',
      }),
    ).toBe(false);
  });
});

describe('getEffectivePlan (Supabase authority)', () => {
  beforeEach(() => {
    for (const k of ['NEXT_PUBLIC_SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY']) {
      ENV_BACKUP[k] = process.env[k];
    }
    process.env['NEXT_PUBLIC_SUPABASE_URL'] = 'http://supabase.test';
    process.env['SUPABASE_SERVICE_ROLE_KEY'] = 'svc-key';

    currentSupabase = undefined;
    supabaseThrows = false;
    currentSqlite = undefined;
    mocks.getSupabaseAdmin.mockImplementation(makeSupabaseClient);
    mocks.getDb.mockImplementation(makeSqliteClient);
  });

  afterEach(() => {
    for (const [k, v] of Object.entries(ENV_BACKUP)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it('returns the paid plan while subscription_end is in the future', async () => {
    currentSupabase = {
      tier: 'ENTERPRISE',
      subscription_end: new Date(Date.now() + 86_400_000).toISOString(),
      paypal_subscription_id: null,
    };
    expect(await getEffectivePlan('user-1')).toBe('ENTERPRISE');
  });

  it('returns null when subscription_end lapsed with no PayPal tracked (stale-tier window closed)', async () => {
    currentSupabase = {
      tier: 'ENTERPRISE',
      subscription_end: new Date(Date.now() - 60_000).toISOString(),
      paypal_subscription_id: null,
    };
    expect(await getEffectivePlan('user-1')).toBeNull();
  });

  it('keeps the plan for a PayPal-tracked profile even when subscription_end is in the past', async () => {
    currentSupabase = {
      tier: 'ENTERPRISE',
      subscription_end: new Date(Date.now() - 60_000).toISOString(),
      paypal_subscription_id: 'sub-123',
    };
    expect(await getEffectivePlan('user-1')).toBe('ENTERPRISE');
  });

  it('keeps the plan for an admin grant (subscription_end null)', async () => {
    currentSupabase = {
      tier: 'ENTERPRISE',
      subscription_end: null,
      paypal_subscription_id: null,
    };
    expect(await getEffectivePlan('user-1')).toBe('ENTERPRISE');
  });

  it('returns null for a corrupt/invalid subscription_end with no PayPal (fail-closed)', async () => {
    currentSupabase = {
      tier: 'ENTERPRISE',
      subscription_end: 'garbage-timestamp',
      paypal_subscription_id: null,
    };
    expect(await getEffectivePlan('user-1')).toBeNull();
  });

  it('keeps the plan for a corrupt/invalid subscription_end when PayPal is tracked (authority)', async () => {
    currentSupabase = {
      tier: 'ENTERPRISE',
      subscription_end: 'garbage-timestamp',
      paypal_subscription_id: 'sub-123',
    };
    expect(await getEffectivePlan('user-1')).toBe('ENTERPRISE');
  });

  it('maps a FREE tier to no-plan (FREE was never a returned PlanId; envelope maps null → FREE caps)', async () => {
    currentSupabase = {
      tier: 'FREE',
      subscription_end: new Date(Date.now() - 60_000).toISOString(),
      paypal_subscription_id: null,
    };
    expect(await getEffectivePlan('user-1')).toBeNull();
  });

  it('returns null for an unknown tier', async () => {
    currentSupabase = { tier: 'NOT_A_PLAN', subscription_end: null, paypal_subscription_id: null };
    expect(await getEffectivePlan('user-1')).toBeNull();
  });

  it('falls back to the local mirror when Supabase is down and honors expiry there too', async () => {
    supabaseThrows = true;
    currentSqlite = {
      tier: 'ENTERPRISE',
      subscription_end: new Date(Date.now() - 60_000).toISOString(),
      paypal_subscription_id: null,
    };
    expect(await getEffectivePlan('user-1')).toBeNull();
  });

  it('falls back to the local mirror and grants when the local end is still in the future', async () => {
    supabaseThrows = true;
    currentSqlite = {
      tier: 'ENTERPRISE',
      subscription_end: new Date(Date.now() + 86_400_000).toISOString(),
      paypal_subscription_id: null,
    };
    expect(await getEffectivePlan('user-1')).toBe('ENTERPRISE');
  });
});

describe('getProfileEntitlement (read path)', () => {
  beforeEach(() => {
    for (const k of ['NEXT_PUBLIC_SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY']) {
      ENV_BACKUP[k] = process.env[k];
    }
    process.env['NEXT_PUBLIC_SUPABASE_URL'] = 'http://supabase.test';
    process.env['SUPABASE_SERVICE_ROLE_KEY'] = 'svc-key';

    currentSupabase = undefined;
    supabaseThrows = false;
    currentSqlite = undefined;
    mocks.getSupabaseAdmin.mockImplementation(makeSupabaseClient);
    mocks.getDb.mockImplementation(makeSqliteClient);
  });

  afterEach(() => {
    for (const [k, v] of Object.entries(ENV_BACKUP)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it('reads tier + subscription_end + paypal_subscription_id from Supabase', async () => {
    currentSupabase = {
      tier: 'PRO',
      subscription_end: '2026-12-31T00:00:00Z',
      paypal_subscription_id: 'sub-x',
    };
    expect(await getProfileEntitlement('user-1')).toEqual({
      tier: 'PRO',
      subscriptionEnd: '2026-12-31T00:00:00Z',
      paypalSubscriptionId: 'sub-x',
    });
  });

  it('falls back to the local mirror when Supabase returns nothing', async () => {
    currentSupabase = null;
    currentSqlite = {
      tier: 'ENTERPRISE',
      subscription_end: null,
      paypal_subscription_id: 'sub-local',
    };
    expect(await getProfileEntitlement('user-1')).toEqual({
      tier: 'ENTERPRISE',
      subscriptionEnd: null,
      paypalSubscriptionId: 'sub-local',
    });
  });
});
