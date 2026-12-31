/**
 * G3-B regression — a stale worker must never publish a verdict it does not own.
 *
 * Exploit scenario: job is PROCESSING, the webhook cancels it (force-push /
 * re-push), and the in-flight worker finishes and publishes its scan verdict
 * anyway. `complete()` used to offer no ownership signal, so the worker could
 * not tell "I won the transition" from "I lost it to a cancel/reassign".
 *
 * Safe properties (enforced by `SupabaseJobQueue.complete` / `isProcessing`,
 * the authority gate the worker checks before publishing):
 *   - complete() returns FALSE when the job is no longer PROCESSING: the worker
 *     must not publish a verdict (it closes the check-run as cancelled);
 *   - complete() returns TRUE only when the row is still PROCESSING with THIS
 *     worker's lease token (the reactivate-reclaim collision: same row id,
 *     different execution, cannot win);
 *   - retry() never resurrects a CANCELLED job.
 *
 * Regression of exploit-probe G3.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  checkRunOutcomeForCompletion,
  checkRunOutcomeForError,
} from '../../../packages/worker/outcome.js';

interface MockJob {
  id: string;
  status: string;
  metadata: Record<string, unknown>;
  claimed_until: string | null;
  [key: string]: unknown;
}

let mockJobs: MockJob[] = [];

function makeMockSupabase() {
  const rpcHandlers: Record<string, (params: Record<string, unknown>) => Promise<{ data: unknown; error: unknown }>> = {};

  function matches(j: MockJob, filters: Array<[string, unknown]>): boolean {
    return filters.every(([col, val]) => {
      if (col === 'metadata->>worker_lease') return j.metadata?.worker_lease === val;
      return j[col] === val;
    });
  }

  function makeSelectBuilder() {
    const filters: Array<[string, unknown]> = [];
    const sel = {
      eq: (col: string, val: unknown) => { filters.push([col, val]); return sel; },
      order: () => sel,
      limit: () => sel,
      maybeSingle: async () => {
        const found = mockJobs.find((j) => matches(j, filters));
        return { data: found || null, error: null };
      },
      single: async () => {
        const found = mockJobs.find((j) => matches(j, filters));
        return { data: found || null, error: found ? null : { message: 'not found' } };
      },
    };
    return sel;
  }

  function makeUpdateBuilder(updates: Record<string, unknown>) {
    const filters: Array<[string, unknown]> = [];
    const upd = {
      eq: (col: string, val: unknown) => { filters.push([col, val]); return upd; },
      in: (col: string, val: unknown[]) => { filters.push([col, val]); return upd; },
      select: async (cols?: string) => {
        const matched = mockJobs.filter((j) => matches(j, filters));
        for (const row of matched) Object.assign(row, updates);
        return { data: matched, error: null };
      },
      then: async (resolve: (v: { data: unknown; error: unknown }) => void) => {
        const matched = mockJobs.filter((j) => matches(j, filters));
        for (const row of matched) Object.assign(row, updates);
        resolve({ data: matched, error: null });
      },
    };
    return upd;
  }

  return {
    from: (table: string) => ({
      select: (cols?: string) => makeSelectBuilder(),
      update: (updates: Record<string, unknown>) => makeUpdateBuilder(updates),
      insert: async () => ({ data: null, error: null }),
    }),
    rpc: async (name: string, params: Record<string, unknown>) => {
      const handler = rpcHandlers[name];
      if (handler) return handler(params);
      return { data: null, error: { message: `Unknown RPC: ${name}` } };
    },
    channel: () => ({ on: () => ({ subscribe: () => {} }) }),
    removeChannel: () => {},
    _rpcHandlers: rpcHandlers,
  };
}

describe('G3-B regression: completion authority is an atomic won transition', () => {
  let SupabaseJobQueue: typeof import('../../../packages/worker/queue/job-queue.cjs').SupabaseJobQueue;
  let queue: InstanceType<typeof SupabaseJobQueue>;
  let mockSupabase: ReturnType<typeof makeMockSupabase>;

  beforeEach(async () => {
    vi.resetModules();
    mockJobs = [];
    mockSupabase = makeMockSupabase();
    const mod = await import('../../../packages/worker/queue/job-queue.cjs');
    SupabaseJobQueue = mod.SupabaseJobQueue;
    queue = new SupabaseJobQueue('https://test.supabase.co', 'test-key');
    Object.assign(queue, { supabase: mockSupabase });
  });

  it('complete() returns FALSE for a CANCELLED job — no verdict may be published', async () => {
    mockJobs = [{ id: 'g3', status: 'CANCELLED', metadata: { worker_lease: 'tok-1' }, claimed_until: null }];

    const won = await queue.complete('g3', { status: 'COMPLETED', metadata: { verdict: 'clean' } }, 'tok-1');

    expect(won).toBe(false);
    expect(mockJobs[0].status).toBe('CANCELLED');
  });

  it('complete() returns TRUE only when PROCESSING with the same lease', async () => {
    mockJobs = [{ id: 'g3', status: 'PROCESSING', metadata: { worker_lease: 'tok-1' }, claimed_until: new Date().toISOString() }];

    const won = await queue.complete('g3', { status: 'COMPLETED', metadata: { verdict: 'dirty' } }, 'tok-1');

    expect(won).toBe(true);
    expect(mockJobs[0].status).toBe('COMPLETED');
  });

  it('complete() returns FALSE when the row was reassigned to a NEW lease (reactivate-reclaim collision)', async () => {
    // Same row id (B2 reactivation reuses the row), now PROCESSING under a NEW
    // worker's lease. The OLD worker's completion must NOT win.
    mockJobs = [{ id: 'g3', status: 'PROCESSING', metadata: { worker_lease: 'tok-new' }, claimed_until: new Date().toISOString() }];

    const won = await queue.complete('g3', { status: 'COMPLETED', metadata: { verdict: 'stale' } }, 'tok-old');

    expect(won).toBe(false);
    expect(mockJobs[0].status).toBe('PROCESSING');
  });

  it('isProcessing() reflects the authority check (status + lease)', async () => {
    mockJobs = [
      { id: 'a', status: 'PROCESSING', metadata: { worker_lease: 'tok-a' }, claimed_until: new Date().toISOString() },
      { id: 'b', status: 'PROCESSING', metadata: { worker_lease: 'tok-b' }, claimed_until: new Date().toISOString() },
      { id: 'c', status: 'CANCELLED', metadata: { worker_lease: 'tok-c' }, claimed_until: null },
    ];

    expect(await queue.isProcessing('a', 'tok-a')).toBe(true);
    expect(await queue.isProcessing('b', 'tok-a')).toBe(false); // lease mismatch
    expect(await queue.isProcessing('c', 'tok-c')).toBe(false); // cancelled
  });

  it('retry() never resurrects a CANCELLED job', async () => {
    mockJobs = [{ id: 'c2', status: 'CANCELLED', metadata: {}, claimed_until: null }];

    await queue.retry('c2');

    expect(mockJobs[0].status).toBe('CANCELLED');
  });
});

describe('G3-A regression: publication decision maps a lost transition to cancelled, never a verdict', () => {
  const job = { id: 'j1', repo_full_name: 'acme/widgets', scan_type: 'PR' } as never;

  it('won completion => publishes the scan verdict (conclusion from scan results)', () => {
    const outcome = checkRunOutcomeForCompletion(true, { verdict: 'clean', riskScore: 0 });
    expect(outcome.status).toBe('completed');
    expect(outcome.formatter(job).conclusion).not.toBe('cancelled');
  });

  it('lost completion => closes the check-run as cancelled, never the verdict', () => {
    const outcome = checkRunOutcomeForCompletion(false, { verdict: 'clean', riskScore: 0 });
    expect(outcome.status).toBe('completed');
    expect(outcome.formatter(job).conclusion).toBe('cancelled');
    expect(outcome.formatter(job).summary).toBe('Scan cancelled');
  });

  it('error WITHOUT execution ownership => cancelled, never a FAILED verdict', () => {
    const outcome = checkRunOutcomeForError(false, new Error('boom'));
    expect(outcome.formatter(job).conclusion).toBe('cancelled');
  });

  it('error WITH execution ownership => FAILED verdict is still published', () => {
    const outcome = checkRunOutcomeForError(true, new Error('boom'));
    expect(outcome.formatter(job).conclusion).toBe('failure');
  });
});
