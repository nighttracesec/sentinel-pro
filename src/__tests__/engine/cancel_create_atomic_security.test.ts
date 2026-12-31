/**
 * TX#7 regression — cancel-and-create must be atomic and fail-closed.
 *
 * Exploit scenario: on a `synchronize` the route cancelled live scans and then
 * inserted the new job, IGNORING the cancel result. If the cancel UPDATE failed,
 * the old PROCESSING job survived AND a new PENDING job was created → two
 * concurrent scans of one PR (double usage counters, conflicting conclusions).
 *
 * Safe properties (enforced by `cancel_and_create_scan_job`, one transaction,
 * and the route's fail-closed error propagation):
 *   - a failed cancel/create => HTTP 500 (GitHub re-delivers), NO new job
 *     inserted, the old execution is the sole survivor (single active execution);
 *   - success => old live scans of the PR are CANCELLED, the new SHA has exactly
 *     one PENDING job;
 *   - a re-push of a CANCELLED SHA still reactivates in place (B2 preserved);
 *   - a `closed` event with a failed cancel also fails closed.
 *
 * Regression of exploit-probe TX#7.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { NextRequest } from 'next/server';
import { POST } from '../../app/api/github-app/webhook/route';

const mocks = vi.hoisted(() => ({
  createClient: vi.fn(),
  verifyWebhookPayload: vi.fn(),
  determineScanPriority: vi.fn(),
  storeInstallation: vi.fn(),
  removeInstallation: vi.fn(),
  getInstallationRepos: vi.fn(),
}));

vi.mock('@supabase/supabase-js', () => ({ createClient: mocks.createClient }));
vi.mock('@/lib/github-app', () => ({
  verifyWebhookPayload: mocks.verifyWebhookPayload,
  determineScanPriority: mocks.determineScanPriority,
  storeInstallation: mocks.storeInstallation,
  removeInstallation: mocks.removeInstallation,
  getInstallationRepos: mocks.getInstallationRepos,
}));

const REPO = 'acme/widgets';
const SHA_OLD = 'sha-old';
const SHA_NEW = 'sha-new';

interface JobRow {
  id: string;
  status: string;
  repo_full_name: string;
  pr_number: number;
  pr_commit_sha?: string;
  dedup_key?: string;
  claimed_until?: string | null;
  error_message?: string | null;
  metadata?: Record<string, unknown>;
}

interface Filter { op: 'eq' | 'in'; field: string; value: unknown }

function makeFakeSupabase(cancelFails: boolean) {
  const jobs: JobRow[] = [
    {
      id: 'old-job',
      status: 'PROCESSING',
      repo_full_name: REPO,
      pr_number: 42,
      pr_commit_sha: SHA_OLD,
      dedup_key: `${REPO}#${SHA_OLD}`,
      claimed_until: new Date(Date.now() + 60_000).toISOString(),
      metadata: { check_run_id: 111, worker_lease: 'tok-old' },
    },
  ];
  const repositories: Array<Record<string, unknown>> = [{ id: 'repo-hash-1', github_full_name: REPO }];

  const tableRows = (table: string): Array<Record<string, unknown>> =>
    table === 'scan_jobs' ? (jobs as unknown as Array<Record<string, unknown>>) : repositories;

  const matches = (row: Record<string, unknown>, filters: Filter[]): boolean =>
    filters.every((f) => {
      if (f.op === 'eq') return row[f.field] === f.value;
      if (f.op === 'in') return (f.value as unknown[]).includes(row[f.field]);
      return true;
    });

  function builder(table: string) {
    const state: { filters: Filter[] } = { filters: [] };
    const q = {
      select: () => q,
      eq: (field: string, value: unknown) => { state.filters.push({ op: 'eq', field, value }); return q; },
      in: (field: string, value: unknown[]) => { state.filters.push({ op: 'in', field, value }); return q; },
      not: () => q,
      lt: () => q,
      is: () => q,
      order: () => q,
      limit: () => q,
      maybeSingle: async () => {
        const rows = tableRows(table).filter((r) => matches(r, state.filters));
        return Promise.resolve({ data: rows[0] ?? null, error: null });
      },
      insert: async (payload: Record<string, unknown>) => {
        jobs.push({ ...(payload as unknown as JobRow), id: `job-${jobs.length + 1}` });
        return Promise.resolve({ data: null, error: null });
      },
      update: (payload: Record<string, unknown>) => {
        const upd = {
          eq: (field: string, value: unknown) => { state.filters.push({ op: 'eq', field, value }); return upd; },
          in: (field: string, value: unknown[]) => { state.filters.push({ op: 'in', field, value }); return upd; },
          then: async (resolve: (v: { data: null; error: unknown }) => void) => {
            if (cancelFails && table === 'scan_jobs' && state.filters.some((f) => f.field === 'pr_number')) {
              resolve({ data: null, error: { message: 'connection refused during cancel' } });
              return;
            }
            for (const row of tableRows(table).filter((r) => matches(r, state.filters))) {
              Object.assign(row, payload);
            }
            resolve({ data: null, error: null });
          },
        };
        return upd;
      },
    };
    return q;
  }

  return {
    jobs,
    from: builder,
    rpc: async (fn: string, params: Record<string, unknown>) => {
      if (fn !== 'cancel_and_create_scan_job') {
        return { data: null, error: { message: `Unknown RPC: ${fn}` } };
      }
      if (cancelFails) {
        return { data: null, error: { message: 'cancel_and_create_scan_job failed' } };
      }
      const pRepo = params.p_repo_full_name as string;
      const pPr = params.p_pr_number as number;
      const pSha = params.p_commit_sha as string;
      const dedupKey = `${pRepo}#${pSha}`;

      for (const row of jobs) {
        if (row.repo_full_name === pRepo && row.pr_number === pPr && (row.status === 'PENDING' || row.status === 'PROCESSING')) {
          row.status = 'CANCELLED';
          row.claimed_until = null;
        }
      }

      const existing = jobs.find((j) => j.dedup_key === dedupKey);
      if (!existing) {
        jobs.push({
          id: `job-${jobs.length + 1}`,
          status: 'PENDING',
          repo_full_name: pRepo,
          pr_number: pPr,
          pr_commit_sha: pSha,
          dedup_key: dedupKey,
          claimed_until: null,
          metadata: { source: 'github_app_webhook', event: 'pull_request' },
        });
        const created = jobs[jobs.length - 1];
        return { data: { id: created.id, status: 'PENDING', suppressed: false }, error: null };
      }
      if (['PENDING', 'PROCESSING', 'COMPLETED'].includes(existing.status)) {
        return { data: { id: existing.id, status: existing.status, suppressed: true }, error: null };
      }
      Object.assign(existing, {
        status: 'PENDING',
        pr_commit_sha: pSha,
        claimed_until: null,
        error_message: null,
        metadata: { source: 'github_app_webhook', event: 'pull_request' },
      });
      return { data: { id: existing.id, status: 'PENDING', suppressed: false }, error: null };
    },
  };
}

const ENV_BACKUP: Record<string, string | undefined> = {};

function webhookRequest(action: string, sha: string, delivery: string): NextRequest {
  const payload = {
    action,
    pull_request: { number: 42, head: { sha }, base: { ref: 'main' } },
    repository: { full_name: REPO },
    installation: { id: 9001 },
  };
  return new NextRequest('http://localhost:3000/api/github-app/webhook', {
    method: 'POST',
    body: JSON.stringify(payload),
    headers: {
      'content-type': 'application/json',
      'x-github-event': 'pull_request',
      'x-github-delivery': delivery,
      'x-hub-signature-256': 'sha256=valid',
    },
  });
}

beforeEach(() => {
  for (const k of ['NEXT_PUBLIC_SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY']) {
    ENV_BACKUP[k] = process.env[k];
  }
  process.env.NEXT_PUBLIC_SUPABASE_URL = 'http://supabase.test';
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'svc-key';
  vi.clearAllMocks();
  mocks.verifyWebhookPayload.mockReturnValue(true);
  mocks.determineScanPriority.mockReturnValue('P0');
  mocks.getInstallationRepos.mockResolvedValue([]);
});

afterEach(() => {
  for (const [k, v] of Object.entries(ENV_BACKUP)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

describe('TX#7 regression: atomic cancel-and-create, fail-closed', () => {
  it('synchronize with a FAILED cancel/create fails closed (500) and inserts NO new job', async () => {
    const fake = makeFakeSupabase(true);
    mocks.createClient.mockReturnValue(fake as never);

    const res = await POST(webhookRequest('synchronize', SHA_NEW, 'del-1'));

    expect(res.status).toBe(500);
    // No double scan: no new job was created and the old execution is untouched.
    expect(fake.jobs.filter((j) => j.pr_commit_sha === SHA_NEW)).toHaveLength(0);
    expect(fake.jobs.filter((j) => j.status === 'PROCESSING')).toHaveLength(1);
  });

  it('synchronize with success: old live scan cancelled, exactly one PENDING job for the new SHA', async () => {
    const fake = makeFakeSupabase(false);
    mocks.createClient.mockReturnValue(fake as never);

    const res = await POST(webhookRequest('synchronize', SHA_NEW, 'del-2'));

    expect(res.status).toBe(200);
    expect(fake.jobs.find((j) => j.id === 'old-job')!.status).toBe('CANCELLED');
    const newJobs = fake.jobs.filter((j) => j.pr_commit_sha === SHA_NEW);
    expect(newJobs).toHaveLength(1);
    expect(newJobs[0].status).toBe('PENDING');
    expect(fake.jobs.filter((j) => j.status === 'PENDING')).toHaveLength(1);
  });

  it('re-push of a CANCELLED SHA via synchronize reactivates the row (B2 preserved through the RPC)', async () => {
    const fake = makeFakeSupabase(false);
    mocks.createClient.mockReturnValue(fake as never);

    // Force-push old -> new cancels old; then re-push back to SHA_OLD reactivates it.
    await POST(webhookRequest('synchronize', SHA_NEW, 'del-2'));
    const res = await POST(webhookRequest('synchronize', SHA_OLD, 'del-3'));

    expect(res.status).toBe(200);
    const oldRows = fake.jobs.filter((j) => j.pr_commit_sha === SHA_OLD);
    expect(oldRows).toHaveLength(1);
    expect(oldRows[0].status).toBe('PENDING');
    expect(oldRows[0].claimed_until).toBeNull();
    expect(fake.jobs.filter((j) => j.status === 'PENDING')).toHaveLength(1);
  });

  it('closed with a FAILED cancel fails closed (500)', async () => {
    const fake = makeFakeSupabase(true);
    mocks.createClient.mockReturnValue(fake as never);

    const res = await POST(webhookRequest('closed', SHA_OLD, 'del-4'));

    expect(res.status).toBe(500);
  });
});
