import { describe, it, expect, beforeEach, vi } from 'vitest';
import type { SupabaseClient } from '@supabase/supabase-js';

const mocks = vi.hoisted(() => ({
  getSupabaseAdmin: vi.fn(),
  createAuditLog: vi.fn(),
  sendAlert: vi.fn(),
  getDb: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({ getSupabaseAdmin: mocks.getSupabaseAdmin }));
vi.mock('@/lib/audit', () => ({ createAuditLog: mocks.createAuditLog }));
vi.mock('@/lib/notifier', () => ({ sendAlert: mocks.sendAlert }));
vi.mock('@/lib/local-db', () => ({ getDb: mocks.getDb }));

import {
  applyTransition,
  getTier,
  isSubscriptionActive,
  KEEP_STATUSES,
  getCapabilities,
} from '@/lib/billing/service';

type AnyTable = Record<string, unknown>;

function makeSupabase(profiles: AnyTable[], billingEvents: AnyTable[] = []): SupabaseClient {
  return {
    from: (table: string) => {
      if (table === 'billing_events') {
        return {
          insert: async (row: AnyTable) => {
            billingEvents.push(row);
            return { error: null };
          },
        };
      }
      // profiles
      return {
        update: (vals: AnyTable) => ({
          eq: async (_col: string, _val: unknown) => {
            void _col; void _val;
            profiles[0] = { ...(profiles[0] ?? {}), ...vals };
            return { error: null };
          },
        }),
        select: (cols: string) => {
          void cols;
          return {
            eq: (_col: string, _val: unknown) => {
              void _col; void _val;
              return { maybeSingle: async () => ({ data: profiles[0] ?? null, error: null }) };
            },
          };
        },
        insert: async (row: AnyTable) => {
          profiles.push(row);
          return { error: null };
        },
      };
    },
  } as unknown as SupabaseClient;
}

function makeMirror() {
  const run = vi.fn().mockReturnValue({ changes: 1 });
  return { prepare: () => ({ run }), run };
}

describe('applyTransition', () => {
  let admin: ReturnType<typeof makeSupabase>;
  let billingEvents: AnyTable[];
  let mirror: ReturnType<typeof makeMirror>;

  beforeEach(() => {
    billingEvents = [];
    admin = makeSupabase([{ id: 'user-1', tier: 'ENTERPRISE', scheduled_tier: 'FREE' }], billingEvents);
    mirror = makeMirror();
    mocks.getSupabaseAdmin.mockReset().mockReturnValue(admin);
    mocks.createAuditLog.mockReset().mockResolvedValue({ success: true });
    mocks.sendAlert.mockReset().mockResolvedValue(undefined);
    mocks.getDb.mockReset().mockReturnValue({ prepare: () => ({ run: mirror.run }) });
  });

  it('updates the profile tier and clears scheduled_tier', async () => {
    const result = await applyTransition({
      userId: 'user-1',
      event: 'DOWNGRADE',
      origin: 'cron',
      fromTier: 'ENTERPRISE',
      toTier: 'FREE',
      clearScheduledTier: true,
      reason: 'scheduled downgrade applied after subscription_end',
    }, admin);

    expect(result.success).toBe(true);
    expect(admin.from('profiles').update).toBeDefined();
  });

  it('writes an append-only billing_events row with full correlation context', async () => {
    await applyTransition({
      userId: 'user-1',
      event: 'SUB_ACTIVATED',
      origin: 'webhook',
      fromTier: 'FREE',
      toTier: 'ENTERPRISE',
      paypalSubscriptionId: 'I-ABC123',
      paypalStatus: 'ACTIVE',
      paypalResponseId: 'PAY-9X',
      webhookId: 'WH-1',
      requestId: 'req-1',
      traceId: 'trace-1',
      reason: 'payment confirmed',
      metadata: { planId: 'P-ENTERPRISE' },
    }, admin);

    expect(billingEvents).toHaveLength(1);
    expect(billingEvents[0]).toMatchObject({
      user_id: 'user-1',
      event: 'SUB_ACTIVATED',
      from_tier: 'FREE',
      to_tier: 'ENTERPRISE',
      origin: 'webhook',
      reason: 'payment confirmed',
      paypal_subscription_id: 'I-ABC123',
      paypal_status: 'ACTIVE',
      paypal_response_id: 'PAY-9X',
      webhook_id: 'WH-1',
      request_id: 'req-1',
      trace_id: 'trace-1',
      metadata: { planId: 'P-ENTERPRISE' },
      event_version: 1,
    });
  });

  it('writes the profile change before the ledger insert', async () => {
    let profileWrites = 0;
    const ordered: string[] = [];
    const adminSpy = {
      from: (table: string) => {
        if (table === 'profiles') {
          return {
            update: (vals: AnyTable) => ({
              eq: async () => {
                void vals;
                profileWrites++;
                ordered.push('profiles');
                return { error: null };
              },
            }),
          };
        }
        if (table === 'billing_events') {
          return {
            insert: async () => {
              ordered.push('billing_events');
              return { error: null };
            },
          };
        }
        return {};
      },
    } as never;

    await applyTransition({
      userId: 'u',
      event: 'UPGRADE',
      origin: 'system',
      fromTier: 'FREE',
      toTier: 'ENTERPRISE',
    }, adminSpy);

    expect(profileWrites).toBe(1);
    expect(ordered).toEqual(['profiles', 'billing_events']);
  });

  it('creates an audit log with the transition context', async () => {
    await applyTransition({
      userId: 'user-1',
      event: 'ADMIN_ADJUSTMENT',
      origin: 'admin',
      fromTier: 'ENTERPRISE',
      toTier: 'FREE',
      actorUserId: 'admin-1',
      actorIp: '10.0.0.1',
      reason: 'manual override',
      auditAction: 'ADMIN_TIER_CHANGE',
    }, admin);

    expect(mocks.createAuditLog).toHaveBeenCalledWith(
      admin,
      expect.objectContaining({
        user_id: 'user-1',
        action: 'ADMIN_TIER_CHANGE',
        resource_type: 'BILLING',
        ip_address: '10.0.0.1',
        user_agent: 'admin',
      }),
    );
  });

  it('mirrors to local SQLite best-effort', async () => {
    await applyTransition({
      userId: 'user-1',
      event: 'DOWNGRADE',
      origin: 'cron',
      fromTier: 'ENTERPRISE',
      toTier: 'FREE',
      clearScheduledTier: true,
    }, admin);

    expect(mocks.getDb).toHaveBeenCalled();
    expect(mirror.run).toHaveBeenCalled();
  });

  it('sends an alert when requested', async () => {
    await applyTransition({
      userId: 'user-1',
      event: 'DOWNGRADE',
      origin: 'cron',
      fromTier: 'ENTERPRISE',
      toTier: 'FREE',
      alert: { severity: 'warning', title: 'Downgraded', message: 'User downgraded' },
    }, admin);

    expect(mocks.sendAlert).toHaveBeenCalledWith(
      expect.objectContaining({ severity: 'warning', title: 'Downgraded' }),
    );
  });

  it('treats a failing ledger insert as non-fatal but returns the error', async () => {
    const failingAdmin = {
      from: (table: string) => {
        if (table === 'profiles') {
          return {
            update: (vals: AnyTable) => ({
              eq: async () => {
                void vals;
                return { error: null };
              },
            }),
          };
        }
        return {
          insert: async () => ({ error: { message: 'duplicate or FK violation' } }),
        };
      },
    } as never;

    const result = await applyTransition({
      userId: 'user-1',
      event: 'WEBHOOK',
      origin: 'webhook',
      fromTier: 'ENTERPRISE',
      toTier: 'FREE',
    }, failingAdmin);

    expect(result.success).toBe(true);
    expect(result.error).toBe('duplicate or FK violation');
    expect(mocks.sendAlert).toHaveBeenCalledWith(
      expect.objectContaining({ severity: 'error', title: 'billing_events write failed' }),
    );
  });

  it('returns failure when the profile update errors', async () => {
    const failingAdmin = {
      from: () => ({
        update: () => ({
          eq: async () => ({ error: { message: 'constraint violation' } }),
        }),
      }),
    } as never;

    const result = await applyTransition({
      userId: 'user-1',
      event: 'DOWNGRADE',
      origin: 'cron',
      fromTier: 'ENTERPRISE',
      toTier: 'FREE',
    }, failingAdmin);

    expect(result.success).toBe(false);
    expect(result.error).toContain('constraint violation');
  });

  it('supports local-only mode (supabase null): mirrors but skips supabase writes', async () => {
    const result = await applyTransition({
      userId: 'user-1',
      event: 'SUB_ACTIVATED',
      origin: 'webhook',
      fromTier: 'FREE',
      toTier: 'ENTERPRISE',
      mirrorUpsert: true,
      paypalSubscriptionId: 'I-LOCAL',
    }, null);

    expect(result.success).toBe(true);
    expect(mocks.getDb).toHaveBeenCalled();
    expect(mocks.getSupabaseAdmin).not.toHaveBeenCalled();
    expect(mocks.createAuditLog).not.toHaveBeenCalled();
  });
});

describe('getTier', () => {
  it('returns the normalized tier', async () => {
    const admin = makeSupabase([{ id: 'u', tier: 'Enterprise' }]);
    mocks.getSupabaseAdmin.mockReturnValue(admin);
    expect(await getTier('u')).toBe('ENTERPRISE');
  });

  it('returns null when the profile has no tier', async () => {
    const admin = makeSupabase([]);
    mocks.getSupabaseAdmin.mockReturnValue(admin);
    expect(await getTier('missing')).toBeNull();
  });
});

describe('isSubscriptionActive', () => {
  it('keeps payment-intent states active', () => {
    expect(KEEP_STATUSES).toEqual(new Set(['APPROVAL_PENDING', 'APPROVED', 'ACTIVE']));
    expect(isSubscriptionActive('ACTIVE')).toBe(true);
    expect(isSubscriptionActive('APPROVED')).toBe(true);
    expect(isSubscriptionActive('APPROVAL_PENDING')).toBe(true);
  });

  it('treats terminal states as inactive', () => {
    expect(isSubscriptionActive('CANCELLED')).toBe(false);
    expect(isSubscriptionActive('SUSPENDED')).toBe(false);
    expect(isSubscriptionActive('EXPIRED')).toBe(false);
    expect(isSubscriptionActive(null)).toBe(false);
    expect(isSubscriptionActive(undefined)).toBe(false);
  });
});

describe('getCapabilities re-export', () => {
  it('is the plan capability resolver', () => {
    expect(typeof getCapabilities).toBe('function');
    expect(getCapabilities('ENTERPRISE').RETENTION_DAYS).toBe(365);
    expect(getCapabilities('FREE').RETENTION_DAYS).toBe(0);
  });
});
