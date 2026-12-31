import { describe, it, expect, vi } from 'vitest';
import type { SupabaseClient } from '@supabase/supabase-js';
import { claimWebhookEvent, finishWebhookEvent, recoverStuckWebhookEvents } from '@/lib/billing/webhook-idempotency';

type RpcCall = { fn: string; args: Record<string, unknown> };

function fakeAdmin(overrides: { result?: string | number | null; error?: string | null } = {}) {
  const calls: RpcCall[] = [];
  const admin = {
    rpc: async (fn: string, args: Record<string, unknown>) => {
      calls.push({ fn, args });
      if (overrides.error) return { data: null, error: { message: overrides.error } };
      return { data: overrides.result ?? 'CLAIMED', error: null };
    },
  } as unknown as SupabaseClient;
  return { admin, calls };
}

describe('claimWebhookEvent', () => {
  it('returns CLAIMED when the RPC hands the delivery to us', async () => {
    const { admin, calls } = fakeAdmin({ result: 'CLAIMED' });
    const claim = await claimWebhookEvent(admin, 'evt-1', 'BILLING.SUBSCRIPTION.ACTIVATED');

    expect(claim.result).toBe('CLAIMED');
    expect(claim.error).toBeUndefined();
    expect(calls).toEqual([
      { fn: 'claim_webhook_event', args: { p_event_id: 'evt-1', p_event_type: 'BILLING.SUBSCRIPTION.ACTIVATED' } },
    ]);
  });

  it('surfaces COMPLETED (already processed) without error', async () => {
    const { admin } = fakeAdmin({ result: 'COMPLETED' });
    const claim = await claimWebhookEvent(admin, 'evt-2', 'PAYMENT.SALE.COMPLETED');
    expect(claim.result).toBe('COMPLETED');
  });

  it('surfaces IN_FLIGHT (another delivery is processing)', async () => {
    const { admin } = fakeAdmin({ result: 'IN_FLIGHT' });
    const claim = await claimWebhookEvent(admin, 'evt-3', 'x');
    expect(claim.result).toBe('IN_FLIGHT');
  });

  it('returns an error result when the RPC fails (route must 500)', async () => {
    const { admin } = fakeAdmin({ error: 'relation does not exist' });
    const claim = await claimWebhookEvent(admin, 'evt-4', 'x');
    expect(claim.result).toBe('IN_FLIGHT');
    expect(claim.error).toBe('relation does not exist');
  });

  it('treats an unexpected RPC payload as a failed claim', async () => {
    const { admin } = fakeAdmin({ result: 42 as unknown as string });
    const claim = await claimWebhookEvent(admin, 'evt-5', 'x');
    expect(claim.result).toBe('IN_FLIGHT');
    expect(claim.error).toContain('unexpected claim result');
  });
});

describe('finishWebhookEvent', () => {
  it('marks the event completed on success', async () => {
    const { admin, calls } = fakeAdmin();
    await finishWebhookEvent(admin, 'evt-1', true);
    expect(calls).toEqual([
      { fn: 'finish_webhook_event', args: { p_event_id: 'evt-1', p_success: true } },
    ]);
  });

  it('marks the event failed so a retry reprocesses it', async () => {
    const { admin, calls } = fakeAdmin();
    await finishWebhookEvent(admin, 'evt-1', false);
    expect(calls[0].args.p_success).toBe(false);
  });

  it('never throws on RPC failure (best-effort)', async () => {
    const admin = { rpc: vi.fn(async () => ({ data: null, error: { message: 'boom' } })) } as unknown as SupabaseClient;
    await expect(finishWebhookEvent(admin, 'evt-1', true)).resolves.toBeUndefined();
  });
});

describe('recoverStuckWebhookEvents', () => {
  it('calls the recovery RPC with the 5-minute lease', async () => {
    const { admin, calls } = fakeAdmin({ result: 3 });
    const recovered = await recoverStuckWebhookEvents(admin);
    expect(recovered).toBe(3);
    expect(calls).toEqual([
      { fn: 'recover_stuck_webhook_events', args: { p_stale_seconds: 300 } },
    ]);
  });

  it('returns 0 when the RPC reports an error (best-effort)', async () => {
    const admin = { rpc: vi.fn(async () => ({ data: null, error: { message: 'relation does not exist' } })) } as unknown as SupabaseClient;
    await expect(recoverStuckWebhookEvents(admin)).resolves.toBe(0);
  });

  it('returns 0 when the RPC payload is not a number', async () => {
    const { admin } = fakeAdmin({ result: 'nope' as unknown as string });
    await expect(recoverStuckWebhookEvents(admin)).resolves.toBe(0);
  });
});
