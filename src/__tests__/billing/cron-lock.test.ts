import { describe, it, expect, vi } from 'vitest';
import type { SupabaseClient } from '@supabase/supabase-js';
import { acquireCronLock, releaseCronLock } from '@/lib/billing/cron-lock';

function fakeAdmin(result: string | null, error: string | null = null) {
  const calls: { fn: string; args: Record<string, unknown> }[] = [];
  const admin = {
    rpc: async (fn: string, args: Record<string, unknown>) => {
      calls.push({ fn, args });
      if (error) return { data: null, error: { message: error } };
      return { data: result, error: null };
    },
  } as unknown as SupabaseClient;
  return { admin, calls };
}

describe('acquireCronLock', () => {
  it('returns a lock handle when the RPC grants the lock', async () => {
    const { admin, calls } = fakeAdmin('run-abc');
    const lock = await acquireCronLock(admin, 'subscription-reconciliation');

    expect(lock).toEqual({ runId: 'run-abc' });
    expect(calls[0].fn).toBe('acquire_cron_lock');
    expect(calls[0].args).toMatchObject({ p_name: 'subscription-reconciliation' });
    expect(calls[0].args.p_ttl_seconds).toBe(900);
  });

  it('returns null when another run holds the lock', async () => {
    const { admin } = fakeAdmin(null);
    const lock = await acquireCronLock(admin, 'downgrades');
    expect(lock).toBeNull();
  });

  it('returns null when the RPC errors (fail closed for overlap)', async () => {
    const { admin } = fakeAdmin('x', 'lock table unavailable');
    const lock = await acquireCronLock(admin, 'downgrades');
    expect(lock).toBeNull();
  });

  it('passes a custom TTL in seconds', async () => {
    const { admin, calls } = fakeAdmin('run-zz');
    await acquireCronLock(admin, 'downgrades', 5 * 60 * 1000);
    expect(calls[0].args.p_ttl_seconds).toBe(300);
  });
});

describe('releaseCronLock', () => {
  it('releases only our own run id', async () => {
    const { admin, calls } = fakeAdmin(null);
    await releaseCronLock(admin, 'subscription-reconciliation', { runId: 'run-abc' });

    expect(calls).toEqual([
      { fn: 'release_cron_lock', args: { p_name: 'subscription-reconciliation', p_run_id: 'run-abc' } },
    ]);
  });

  it('never throws on RPC failure (best-effort)', async () => {
    const admin = { rpc: vi.fn(async () => ({ data: null, error: { message: 'boom' } })) } as unknown as SupabaseClient;
    await expect(releaseCronLock(admin, 'downgrades', { runId: 'run-abc' })).resolves.toBeUndefined();
  });
});
