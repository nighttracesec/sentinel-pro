/**
 * B2 regression — re-push must never be suppressed by a CANCELLED/FAILED dedup row.
 *
 * A force-push sequence (opened SHA X -> synchronize SHA Y -> synchronize back to
 * SHA X) used to leave SHA X with only a CANCELLED scan_job; createScanJob's
 * dedup lookup matched that row and silently skipped the re-push, so a verdict
 * came back with NO evidence (read as clean). scan_jobs(dedup_key) is UNIQUE
 * (partial index), so the fix must reactivate the row in place rather than insert.
 *
 * Invariants:
 *   - only PENDING / PROCESSING / COMPLETED rows dedupe a re-push;
 *   - a CANCELLED (or FAILED) dedup row is reactivated into a fresh PENDING scan
 *     (same row id — no duplicate insert, unique dedup_key preserved);
 *   - a still-active (PENDING/COMPLETED) SHA still dedupes (no double scan);
 *   - an unknown SHA creates a fresh job.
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
const SHA_X = 'sha-x';
const SHA_Y = 'sha-y';
const SHA_Z = 'sha-z';
const SHA_Q = 'sha-q';
const SHA_W = 'sha-w';
const SHA_F = 'sha-f';
const KEY_X = `${REPO}#${SHA_X}`;
const KEY_Z = `${REPO}#${SHA_Z}`;
const KEY_Q = `${REPO}#${SHA_Q}`;
const KEY_W = `${REPO}#${SHA_W}`;
const KEY_F = `${REPO}#${SHA_F}`;

interface JobRow {
  id: string;
  user_id?: string;
  dedup_key?: string | null;
  status: string;
  repo_full_name: string;
  pr_number: number;
  pr_commit_sha?: string;
  claimed_until?: string | null;
  error_message?: string | null;
  metadata?: Record<string, unknown>;
}

type Row = Record<string, unknown>;

interface Filter { op: 'eq' | 'in'; field: string; value: unknown }

interface QueryBuilder {
  select: (cols: string) => QueryBuilder;
  eq: (field: string, value: unknown) => QueryBuilder;
  in: (field: string, value: unknown[]) => QueryBuilder;
  not: () => QueryBuilder;
  lt: () => QueryBuilder;
  is: () => QueryBuilder;
  order: () => QueryBuilder;
  limit: () => QueryBuilder;
  upsert: (payload: Row, opts?: unknown) => Promise<{ data: null; error: null }>;
  maybeSingle: () => Promise<{ data: Row | null; error: { message: string } | null }>;
  insert: (payload: Row) => Promise<{ data: null; error: null }>;
  update: (payload: Row) => UpdateBuilder;
}

interface UpdateBuilder {
  eq: (field: string, value: unknown) => UpdateBuilder;
  in: (field: string, value: unknown[]) => UpdateBuilder;
  then: (resolve: (v: { data: null; error: null }) => unknown) => Promise<unknown>;
}

interface FakeSupabase {
  jobs: JobRow[];
  inserts: Array<{ table: string; payload: Row }>;
  from: (table: string) => QueryBuilder;
  rpc: (fn: string, params: Record<string, unknown>) => Promise<{ data: unknown; error: unknown }>;
}

function makeFakeSupabase(): FakeSupabase {
  const jobs: JobRow[] = [];
  const repositories: Row[] = [{ id: 'repo-hash-1', github_full_name: REPO }];
  const inserts: Array<{ table: string; payload: Row }> = [];

  const tableRows = (table: string): Row[] =>
    table === 'scan_jobs' ? (jobs as unknown as Row[]) : repositories;

  const matches = (row: Row, filters: Filter[]): boolean =>
    filters.every((f) => {
      if (f.op === 'eq') return row[f.field] === f.value;
      if (f.op === 'in') return (f.value as unknown[]).includes(row[f.field]);
      return true;
    });

  function builder(table: string): QueryBuilder {
    const state: { filters: Filter[] } = { filters: [] };
    const q: QueryBuilder = {
      select: () => q,
      eq: (field, value) => { state.filters.push({ op: 'eq', field, value }); return q; },
      in: (field, value) => { state.filters.push({ op: 'in', field, value }); return q; },
      not: () => q,
      lt: () => q,
      is: () => q,
      order: () => q,
      limit: () => q,
      upsert: async () => ({ data: null, error: null }),
      maybeSingle: () => {
        const rows = tableRows(table).filter((r) => matches(r, state.filters));
        if (rows.length > 1) return Promise.resolve({ data: null, error: { message: 'multiple rows returned' } });
        return Promise.resolve({ data: rows[0] ?? null, error: null });
      },
      insert: (payload) => {
        inserts.push({ table, payload });
        jobs.push({ ...(payload as unknown as JobRow), id: `job-${jobs.length + 1}` });
        return Promise.resolve({ data: null, error: null });
      },
      update: (payload) => {
        const upd: UpdateBuilder = {
          eq: (field, value) => { state.filters.push({ op: 'eq', field, value }); return upd; },
          in: (field, value) => { state.filters.push({ op: 'in', field, value }); return upd; },
          then: (resolve) => {
            for (const row of tableRows(table).filter((r) => matches(r, state.filters))) {
              Object.assign(row, payload);
            }
            return Promise.resolve({ data: null, error: null }).then(resolve);
          },
        };
        return upd;
      },
    };
    return q;
  }

  return {
    jobs,
    inserts,
    from: builder,
    rpc: async (fn: string, params: Record<string, unknown>) => {
      if (fn !== 'cancel_and_create_scan_job') {
        return { data: null, error: { message: `Unknown RPC: ${fn}` } };
      }
      const pRepo = params.p_repo_full_name as string;
      const pPr = params.p_pr_number as number;
      const pSha = params.p_commit_sha as string;
      const pUser = (params.p_user_id as string) || 'github-app';
      const dedupKey = `${pRepo}#${pSha}`;

      // 1) single active execution per PR: cancel live scans of this PR
      for (const row of jobs) {
        if (row.repo_full_name === pRepo && row.pr_number === pPr && (row.status === 'PENDING' || row.status === 'PROCESSING')) {
          row.status = 'CANCELLED';
          row.claimed_until = null;
        }
      }

      // 2) dedup on repo#sha (live suppress; CANCELLED/FAILED reactivate)
      const existing = jobs.find((j) => j.dedup_key === dedupKey);
      if (!existing) {
        jobs.push({
          id: `job-${jobs.length + 1}`,
          user_id: pUser,
          repo_full_name: pRepo,
          pr_number: pPr,
          pr_commit_sha: pSha,
          status: 'PENDING',
          dedup_key: dedupKey,
          claimed_until: null,
          error_message: null,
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
        repo_full_name: pRepo,
        pr_number: pPr,
        pr_commit_sha: pSha,
        claimed_until: null,
        error_message: null,
        metadata: { source: 'github_app_webhook', event: 'pull_request' },
      });
      return { data: { id: existing.id, status: 'PENDING', suppressed: false }, error: null };
    },
  };
}

let fake: FakeSupabase;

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
  fake = makeFakeSupabase();
  mocks.createClient.mockReturnValue(fake as never);
});

afterEach(() => {
  for (const [k, v] of Object.entries(ENV_BACKUP)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

describe('B2 regression: re-push scan suppression', () => {
  it('re-push of a CANCELLED SHA reactivates the dedup row into a fresh PENDING scan', async () => {
    await POST(webhookRequest('opened', SHA_X, 'del-1'));
    await POST(webhookRequest('synchronize', SHA_Y, 'del-2'));
    await POST(webhookRequest('synchronize', SHA_X, 'del-3'));

    const xRows = fake.jobs.filter((j) => j.dedup_key === KEY_X);
    expect(xRows).toHaveLength(1);
    expect(xRows[0].status).toBe('PENDING');
    expect(xRows[0].claimed_until).toBeNull();
    expect(xRows[0].error_message).toBeNull();
    expect(fake.jobs.filter((j) => j.status === 'PENDING')).toHaveLength(1);
  });

  it('a still-active PENDING SHA still dedupes (no double scan)', async () => {
    await POST(webhookRequest('opened', SHA_Z, 'del-1'));
    await POST(webhookRequest('opened', SHA_Z, 'del-2'));

    const zRows = fake.jobs.filter((j) => j.dedup_key === KEY_Z);
    expect(zRows).toHaveLength(1);
    expect(zRows[0].status).toBe('PENDING');
    expect(fake.inserts.filter((i) => i.payload.dedup_key === KEY_Z)).toHaveLength(1);
  });

  it('a COMPLETED SHA still dedupes (no double scan)', async () => {
    await POST(webhookRequest('opened', SHA_Q, 'del-1'));
    const qRow = fake.jobs.find((j) => j.dedup_key === KEY_Q)!;
    qRow.status = 'COMPLETED';
    await POST(webhookRequest('opened', SHA_Q, 'del-2'));

    const qRows = fake.jobs.filter((j) => j.dedup_key === KEY_Q);
    expect(qRows).toHaveLength(1);
    expect(qRows[0].status).toBe('COMPLETED');
    expect(fake.inserts.filter((i) => i.payload.dedup_key === KEY_Q)).toHaveLength(1);
  });

  it('a FAILED dedup row is reactivated into a fresh PENDING scan', async () => {
    await POST(webhookRequest('opened', SHA_F, 'del-1'));
    const fRow = fake.jobs.find((j) => j.dedup_key === KEY_F)!;
    fRow.status = 'FAILED';
    fRow.error_message = 'worker boom';
    await POST(webhookRequest('opened', SHA_F, 'del-2'));

    const fRows = fake.jobs.filter((j) => j.dedup_key === KEY_F);
    expect(fRows).toHaveLength(1);
    expect(fRows[0].status).toBe('PENDING');
    expect(fRows[0].error_message).toBeNull();
  });

  it('an unknown/other SHA creates a fresh scan job', async () => {
    await POST(webhookRequest('opened', SHA_W, 'del-1'));

    const wRows = fake.jobs.filter((j) => j.dedup_key === KEY_W);
    expect(wRows).toHaveLength(1);
    expect(wRows[0].status).toBe('PENDING');
    expect(fake.inserts).toHaveLength(1);
  });
});
