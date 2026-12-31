/**
 * B3 regression — the downgrades cron must recover stranded PROCESSING scan jobs.
 *
 * `recover_stuck_jobs()` (supabase/migrations/20260703000012_add_claimed_until.sql,
 * no params, returns INTEGER) requeues scan_jobs stranded in PROCESSING after a
 * worker crash. It was defined but never invoked, so an expired-lease job sat in
 * PROCESSING forever and was never re-scanned. The cron now sweeps it alongside
 * the existing PayPal webhook sweep, under the same auth + cron-lock contract.
 *
 * Invariants:
 *   - the cron calls BOTH recover_stuck_jobs and recover_stuck_webhook_events;
 *   - an expired-lease PROCESSING job is requeued: status -> PENDING, claim
 *     (claimed_until) reset, retry_count incremented;
 *   - a PROCESSING job with a still-valid lease is left untouched.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { NextRequest } from 'next/server';
import { GET } from '../../app/api/cron/downgrades/route';

const mocks = vi.hoisted(() => ({
  createClient: vi.fn(),
  sendAlert: vi.fn(),
  getDb: vi.fn(),
}));

vi.mock('@supabase/supabase-js', () => ({ createClient: mocks.createClient }));
vi.mock('@/lib/notifier', () => ({ sendAlert: mocks.sendAlert }));
vi.mock('@/lib/local-db', () => ({ getDb: mocks.getDb }));

interface JobRow {
  id: string;
  status: string;
  repo_full_name: string;
  pr_number: number;
  claimed_until?: string | null;
  updated_at?: string;
  metadata?: Record<string, unknown>;
}

type Row = Record<string, unknown>;

interface Filter { op: 'eq' | 'not' | 'lt'; field: string; value: unknown }

interface CronChain {
  select: (cols: string) => CronChain;
  eq: (field: string, value: unknown) => CronChain;
  not: () => CronChain;
  lt: (field: string, value: unknown) => CronChain;
  is: () => CronChain;
  order: () => CronChain;
  limit: () => CronChain;
  then: (resolve: (v: unknown) => unknown) => Promise<unknown>;
}

interface CronAdmin {
  from: (table: string) => CronChain;
  rpc: (fn: string) => Promise<{ data: unknown; error: unknown }>;
  jobs: JobRow[];
  rpcCalls: string[];
}

function makeAdmin(initial: JobRow[] = []): CronAdmin {
  const jobs: JobRow[] = [...initial];
  const rpcCalls: string[] = [];

  const matches = (row: Row, filters: Filter[]): boolean =>
    filters.every((f) => {
      if (f.op === 'eq') return row[f.field] === f.value;
      if (f.op === 'not') return row[f.field] != null;
      if (f.op === 'lt') return (row[f.field] as string) < (f.value as string);
      return true;
    });

  const admin: CronAdmin = {
    from: (table: string): CronChain => {
      const state: { filters: Filter[] } = { filters: [] };
      const chain: CronChain = {
        select: () => chain,
        eq: (field, value) => { state.filters.push({ op: 'eq', field, value }); return chain; },
        not: () => { state.filters.push({ op: 'not', field: 'deleted_at', value: null }); return chain; },
        lt: (field, value) => { state.filters.push({ op: 'lt', field, value }); return chain; },
        is: () => chain,
        order: () => chain,
        limit: () => chain,
        then: (resolve) => {
          const rows = table === 'scan_jobs' ? jobs.filter((r) => matches(r as unknown as Row, state.filters)) : [];
          return Promise.resolve({ data: rows, error: null }).then(resolve);
        },
      };
      return chain;
    },
    rpc: async (fn: string) => {
      rpcCalls.push(fn);
      if (fn === 'acquire_cron_lock') return { data: 'run-id', error: null };
      if (fn === 'recover_stuck_webhook_events') return { data: 0, error: null };
      if (fn === 'recover_stuck_jobs') {
        // Mirror of the SQL: requeue PROCESSING jobs with an expired lease.
        const now = Date.now();
        let n = 0;
        for (const row of jobs) {
          if (row.status !== 'PROCESSING') continue;
          const leaseDead = row.claimed_until != null && new Date(row.claimed_until).getTime() < now;
          const noLeaseStale =
            row.claimed_until == null &&
            row.updated_at != null &&
            new Date(row.updated_at).getTime() < now - 5 * 60 * 1000;
          if (leaseDead || noLeaseStale) {
            row.status = 'PENDING';
            row.claimed_until = null;
            row.metadata = { ...(row.metadata || {}), retry_count: (Number(row.metadata?.retry_count) || 0) + 1 };
            n++;
          }
        }
        return { data: n, error: null };
      }
      return { data: null, error: null };
    },
    jobs,
    rpcCalls,
  };
  return admin;
}

const ENV_BACKUP: Record<string, string | undefined> = {};

function makeCronRequest(): NextRequest {
  return new NextRequest('http://localhost:3000/api/cron/downgrades', {
    headers: { authorization: 'Bearer test-secret' },
  });
}

function job(id: string, overrides: Partial<JobRow> = {}): JobRow {
  return {
    id,
    status: 'PROCESSING',
    repo_full_name: 'acme/widgets',
    pr_number: 42,
    claimed_until: new Date(Date.now() - 10 * 60 * 1000).toISOString(),
    updated_at: new Date(Date.now() - 20 * 60 * 1000).toISOString(),
    metadata: { source: 'github_app_webhook' },
    ...overrides,
  };
}

beforeEach(() => {
  for (const k of ['CRON_SECRET', 'NEXT_PUBLIC_SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY']) {
    ENV_BACKUP[k] = process.env[k];
  }
  process.env.CRON_SECRET = 'test-secret';
  process.env.NEXT_PUBLIC_SUPABASE_URL = 'http://supabase.test';
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'svc-key';
  vi.clearAllMocks();
  mocks.getDb.mockReturnValue({ prepare: () => ({ run: () => ({ changes: 1 }) }) } as never);
});

afterEach(() => {
  for (const [k, v] of Object.entries(ENV_BACKUP)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

describe('B3 regression: stranded scan-job recovery', () => {
  it('the downgrades cron calls BOTH the scan-job and webhook recovery RPCs', async () => {
    const admin = makeAdmin();
    mocks.createClient.mockReturnValue(admin as never);

    const res = await GET(makeCronRequest());
    expect(res.status).toBe(200);
    expect(admin.rpcCalls).toContain('recover_stuck_jobs');
    expect(admin.rpcCalls).toContain('recover_stuck_webhook_events');
    expect(admin.rpcCalls).toContain('acquire_cron_lock');
  });

  it('an expired-lease PROCESSING scan job is requeued (status/claim reset) when the RPC runs', async () => {
    const admin = makeAdmin([job('job-stranded-1')]);
    mocks.createClient.mockReturnValue(admin as never);

    const res = await GET(makeCronRequest());
    expect(res.status).toBe(200);

    const recovered = admin.jobs[0];
    expect(recovered.status).toBe('PENDING');
    expect(recovered.claimed_until).toBeNull();
    expect(recovered.metadata?.retry_count).toBe(1);
  });

  it('a PROCESSING job with a still-valid lease is left untouched', async () => {
    const admin = makeAdmin([
      job('job-live-1', {
        claimed_until: new Date(Date.now() + 2 * 60 * 1000).toISOString(),
        updated_at: new Date(Date.now() - 1000).toISOString(),
      }),
    ]);
    mocks.createClient.mockReturnValue(admin as never);

    const res = await GET(makeCronRequest());
    expect(res.status).toBe(200);
    expect(admin.jobs[0].status).toBe('PROCESSING');
    expect(admin.jobs[0].claimed_until).not.toBeNull();
  });
});
