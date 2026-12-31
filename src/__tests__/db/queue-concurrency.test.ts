import { describe, it, expect, vi, beforeEach } from 'vitest';

interface MockJob {
  id: string;
  status: string;
  metadata: Record<string, unknown>;
  claimed_until: string | null;
  repo_full_name?: string;
  scan_priority?: string;
  installation_id?: number;
  user_id?: string;
  scan_type?: string;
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
      delete: () => ({ in: () => ({ then: (resolve: (v: unknown) => void) => resolve({ data: null, error: null }) }) }),
      upsert: async () => ({ data: null, error: null }),
    }),
    rpc: async (name: string, params: Record<string, unknown>) => {
      const handler = rpcHandlers[name];
      if (handler) return handler(params);
      return { data: null, error: { message: `Unknown RPC: ${name}` } };
    },
    channel: () => ({
      on: () => ({ subscribe: (cb: (s: string) => void) => { cb('SUBSCRIBED'); } }),
    }),
    removeChannel: () => {},
    _rpcHandlers: rpcHandlers,
  };
}

describe('SupabaseJobQueue Concurrency', () => {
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
    // Replace the real supabase client with our mock
    Object.assign(queue, { supabase: mockSupabase });
  });

  it('dequeue returns null when no PENDING jobs', async () => {
    mockJobs = [
      { id: '1', status: 'PROCESSING', metadata: {}, claimed_until: null },
      { id: '2', status: 'COMPLETED', metadata: {}, claimed_until: null },
    ];
    mockSupabase._rpcHandlers['claim_pending_job'] = async () => {
      const pending = mockJobs.find(j => j.status === 'PENDING');
      return { data: pending || null, error: null };
    };

    const job = await queue.dequeue();
    expect(job).toBeNull();
  });

  it('dequeue returns a PENDING job and marks it PROCESSING', async () => {
    mockJobs = [
      { id: 'a1', status: 'PENDING', metadata: {}, claimed_until: null, repo_full_name: 'test/repo', scan_priority: 'P2' },
    ];

    mockSupabase._rpcHandlers['claim_pending_job'] = async () => {
      const idx = mockJobs.findIndex(j => j.status === 'PENDING');
      if (idx < 0) return { data: null, error: null };
      const job = { ...mockJobs[idx] };
      mockJobs[idx].status = 'PROCESSING';
      mockJobs[idx].claimed_until = new Date(Date.now() + 120000).toISOString();
      return { data: { ...job, status: 'PROCESSING' }, error: null };
    };

    const job = await queue.dequeue();
    expect(job).not.toBeNull();
    expect(job!.id).toBe('a1');
    expect(job!.status).toBe('PROCESSING');
  });

  it('two concurrent workers do not claim the same job', async () => {
    mockJobs = [
      { id: 'j1', status: 'PENDING', metadata: {}, claimed_until: null, repo_full_name: 'test/repo', scan_priority: 'P2' },
      { id: 'j2', status: 'PENDING', metadata: {}, claimed_until: null, repo_full_name: 'test/repo', scan_priority: 'P2' },
    ];

    // Simulate FOR UPDATE SKIP LOCKED: each claim grabs the first available PENDING job
    // and only that caller sees it. Other callers skip it.
    const claimLock = new Set<string>();

    mockSupabase._rpcHandlers['claim_pending_job'] = async () => {
      // Find PENDING not already locked by another concurrent caller
      const available = mockJobs.find(j => j.status === 'PENDING' && !claimLock.has(j.id));
      if (!available) return { data: null, error: null };
      claimLock.add(available.id);
      // Mark claimed
      const idx = mockJobs.findIndex(j => j.id === available.id);
      if (idx >= 0) {
        mockJobs[idx].status = 'PROCESSING';
        mockJobs[idx].claimed_until = new Date(Date.now() + 120000).toISOString();
      }
      return { data: { ...available, status: 'PROCESSING' }, error: null };
    };

    const worker1 = async () => {
      const jobs: string[] = [];
      for (let i = 0; i < 3; i++) {
        const job = await queue.dequeue();
        if (job) jobs.push(job.id);
        await new Promise(r => setTimeout(r, 10));
      }
      return jobs;
    };

    const worker2 = async () => {
      const jobs: string[] = [];
      for (let i = 0; i < 3; i++) {
        const job = await queue.dequeue();
        if (job) jobs.push(job.id);
        await new Promise(r => setTimeout(r, 10));
      }
      return jobs;
    };

    const [claims1, claims2] = await Promise.all([worker1(), worker2()]);
    const allClaims = [...claims1, ...claims2];

    // Exactly 2 jobs were claimed total (no duplicates)
    expect(allClaims.length).toBe(2);
    expect(allClaims.sort()).toEqual(['j1', 'j2']);

    // Both jobs are now PROCESSING
    expect(mockJobs.filter(j => j.status === 'PROCESSING').length).toBe(2);
  });

  it('complete() only updates jobs in PROCESSING status', async () => {
    mockJobs = [
      { id: 'c1', status: 'PROCESSING', metadata: { existing: 'data' }, claimed_until: new Date().toISOString() },
      { id: 'c2', status: 'CANCELLED', metadata: {}, claimed_until: null },
    ];

    mockSupabase._rpcHandlers['heartbeat_job'] = async () => ({ data: true as const, error: null });

    // Complete c1 (PROCESSING) — should succeed
    await queue.complete('c1', { status: 'COMPLETED', metadata: { result: 'ok' } });

    // c1 should be COMPLETED with merged metadata
    const c1 = mockJobs.find(j => j.id === 'c1');
    expect(c1?.status).toBe('COMPLETED');
    expect(c1?.metadata).toEqual({ existing: 'data', result: 'ok' });
    expect(c1?.claimed_until).toBeNull();
  });

  it('complete() does not overwrite CANCELLED status', async () => {
    mockJobs = [
      { id: 'c2', status: 'CANCELLED', metadata: {}, claimed_until: null },
    ];

    // complete() should not update c2 because its status is CANCELLED, not PROCESSING
    await queue.complete('c2', { status: 'COMPLETED', metadata: { result: 'should-not-appear' } });
    const c2 = mockJobs.find(j => j.id === 'c2');
    expect(c2?.status).toBe('CANCELLED');
    expect(c2?.metadata).not.toHaveProperty('result');
  });

  it('heartbeat extends claimed_until', async () => {
    mockJobs = [
      { id: 'h1', status: 'PROCESSING', metadata: {}, claimed_until: new Date(Date.now() + 5000).toISOString() },
    ];

    let heartbeatCalled = false;
    mockSupabase._rpcHandlers['heartbeat_job'] = async () => {
      heartbeatCalled = true;
      const job = mockJobs.find(j => j.id === 'h1');
      if (job) {
        job.claimed_until = new Date(Date.now() + 120000).toISOString();
      }
      return { data: true as const, error: null };
    };

    const result = await queue.heartbeat('h1');
    expect(result).toBe(true);
    expect(heartbeatCalled).toBe(true);

    const h1 = mockJobs.find(j => j.id === 'h1');
    expect(h1?.claimed_until).not.toBeNull();
    const remaining = new Date(h1!.claimed_until!).getTime() - Date.now();
    expect(remaining).toBeGreaterThan(60000);
  });

  it('retry resets to PENDING and clears claimed_until', async () => {
    mockJobs = [
      { id: 'r1', status: 'PROCESSING', metadata: {}, claimed_until: new Date().toISOString() },
    ];

    // Mock the metadata select inside retry
    const origFrom = queue.supabase.from;
    queue.supabase.from = ((table: string) => {
      const chain = origFrom.call(queue.supabase, table) as unknown as Record<string, unknown>;
      const origSelect = chain.select as (cols?: string) => Record<string, unknown>;
      chain.select = (cols?: string) => {
        const sel = origSelect.call(chain, cols) as unknown as Record<string, unknown>;
        const origSingle = sel.single as (options?: unknown) => Promise<{ data: unknown; error: unknown }>;
        sel.single = async (options?: unknown) => {
          const job = mockJobs.find(j => j.id === 'r1');
          return { data: { metadata: job?.metadata || {} }, error: null };
        };
        return sel;
      };
      return chain;
    }) as unknown as typeof queue.supabase.from;

    const result = await queue.retry('r1');
    expect(result).toBe(true);

    const r1 = mockJobs.find(j => j.id === 'r1');
    expect(r1?.status).toBe('PENDING');
    expect(r1?.claimed_until).toBeNull();
    expect(r1?.metadata.retry_count).toBe(1);
    expect(r1?.metadata.retry_at).toBeDefined();
  });
});
