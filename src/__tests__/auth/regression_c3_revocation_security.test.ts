/**
 * C3 REGRESSION — entitlement revocation closes the fail-open.
 *
 * Proves the FIXED behaviour: a tracked PayPal subscription with a known-
 * terminal status (CANCELLED / INACTIVE / EXPIRED) is revoked at request time
 * once the paid window lapsed — even if the CANCELLED webhook and the
 * reconciliation cron both failed. Only a status that still represents payment
 * intent (ACTIVE / APPROVED / APPROVAL_PENDING) protects the profile from a
 * stale local `subscription_end` while the cron catches up. A tracked
 * subscription with NO status recorded stays PayPal-authority (not expired),
 * preserving the D1 reconciliation-gap guarantee.
 *
 * The exploit (fail-open ENTERPRISE grant) is reproduced in
 * exploit_probe_c3_revocation_failopen.test.ts (red on the fixed code).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  isAdmin: vi.fn(),
  getSupabaseAdmin: vi.fn(),
  getDb: vi.fn(),
  getProfileEntitlement: vi.fn(),
  getProfileTier: vi.fn(),
  getProfileField: vi.fn(),
  normalizeStoredTier: vi.fn(),
  getPayPalSession: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({
  isAdmin: mocks.isAdmin,
  getSupabaseAdmin: mocks.getSupabaseAdmin,
}));

vi.mock('@/lib/local-db', () => ({
  getDb: mocks.getDb,
}));

vi.mock('@/lib/db/stores/profile-store', () => ({
  getProfileTier: mocks.getProfileTier,
  getProfileEntitlement: mocks.getProfileEntitlement,
  getProfileField: mocks.getProfileField,
  upsertProfile: vi.fn(),
  normalizeStoredTier: mocks.normalizeStoredTier,
}));

vi.mock('@/lib/session', () => ({
  getPayPalSession: mocks.getPayPalSession,
}));

import { getEffectivePlan, isEntitlementExpired } from '@/lib/plan-gate';
import { assertRemoteScanCapability } from '@/lib/auth/intelligence-auth';

const lapsed = () => new Date(Date.now() - 60_000).toISOString();
const future = () => new Date(Date.now() + 3_600_000).toISOString();

describe('C3 regression: isEntitlementExpired (revocation rule)', () => {
  it('revokes a tracked subscription whose status is terminal once the end lapsed', () => {
    for (const status of ['CANCELLED', 'INACTIVE', 'EXPIRED']) {
      expect(
        isEntitlementExpired({ subscriptionEnd: lapsed(), paypalSubscriptionId: 'sub-123', paypalStatus: status }),
      ).toBe(true);
    }
  });

  it('does NOT revoke a terminal-status subscription while the paid window is still open', () => {
    expect(
      isEntitlementExpired({ subscriptionEnd: future(), paypalSubscriptionId: 'sub-123', paypalStatus: 'CANCELLED' }),
    ).toBe(false);
  });

  it('an ACTIVE / APPROVED / APPROVAL_PENDING status survives a lapsed local end (reconciliation gap)', () => {
    for (const status of ['ACTIVE', 'APPROVED', 'APPROVAL_PENDING']) {
      expect(
        isEntitlementExpired({ subscriptionEnd: lapsed(), paypalSubscriptionId: 'sub-123', paypalStatus: status }),
      ).toBe(false);
    }
  });

  it('a tracked subscription with no recorded status keeps PayPal authority (not expired)', () => {
    expect(
      isEntitlementExpired({ subscriptionEnd: lapsed(), paypalSubscriptionId: 'sub-123', paypalStatus: null }),
    ).toBe(false);
  });

  it('a lapsed end with no tracked subscription is expired; admin grants never expire', () => {
    expect(isEntitlementExpired({ subscriptionEnd: lapsed(), paypalSubscriptionId: null })).toBe(true);
    expect(isEntitlementExpired({ subscriptionEnd: null, paypalSubscriptionId: null })).toBe(false);
    expect(isEntitlementExpired({ subscriptionEnd: null, paypalSubscriptionId: 'sub-123', paypalStatus: 'CANCELLED' })).toBe(false);
  });
});

describe('C3 regression: getEffectivePlan + capability gate (request-time revocation)', () => {
  beforeEach(() => {
    mocks.isAdmin.mockReset().mockReturnValue(false);
    mocks.getSupabaseAdmin.mockReset();
    mocks.getDb.mockReset();
    mocks.getPayPalSession.mockReset().mockResolvedValue(null);
    mocks.getProfileEntitlement.mockReset();
    mocks.getProfileField.mockReset().mockResolvedValue(null);
    mocks.getProfileTier.mockReset().mockResolvedValue('ENTERPRISE');
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('a CANCELLED tracked subscription is revoked: effective plan is null and the gate denies', async () => {
    mocks.getProfileEntitlement.mockResolvedValue({
      tier: 'ENTERPRISE',
      subscriptionEnd: lapsed(),
      paypalSubscriptionId: 'sub-123',
    });
    mocks.getProfileField.mockResolvedValue('CANCELLED');

    expect(await getEffectivePlan('user-1')).toBeNull();

    const gate = await assertRemoteScanCapability('user-1');
    expect(gate.ok).toBe(false);
    if (!gate.ok) {
      expect(gate.status).toBe(403);
    }
  });

  it('an ACTIVE tracked subscription survives: effective plan stays ENTERPRISE', async () => {
    mocks.getProfileEntitlement.mockResolvedValue({
      tier: 'ENTERPRISE',
      subscriptionEnd: lapsed(),
      paypalSubscriptionId: 'sub-123',
    });
    mocks.getProfileField.mockResolvedValue('ACTIVE');

    expect(await getEffectivePlan('user-1')).toBe('ENTERPRISE');
  });

  it('no recorded status preserves the D1 behaviour: effective plan stays ENTERPRISE', async () => {
    mocks.getProfileEntitlement.mockResolvedValue({
      tier: 'ENTERPRISE',
      subscriptionEnd: lapsed(),
      paypalSubscriptionId: 'sub-123',
    });

    expect(await getEffectivePlan('user-1')).toBe('ENTERPRISE');
  });
});
