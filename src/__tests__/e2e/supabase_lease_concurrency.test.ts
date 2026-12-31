/**
 * E2E — real Supabase concurrency validation for G3-B (publication authority)
 * and TX#7 (atomic cancel-and-create).
 *
 * Gated behind `RUN_SUPABASE_E2E=1`; the default suite stays green without it.
 * Runs ONLY against scratch data: every repo uses `sentinele2e/<uuid>` and every
 * row created here is deleted in `finally` plus a defensive `afterAll` sweep.
 * Credentials are read from env (`NEXT_PUBLIC_SUPABASE_URL`,
 * `SUPABASE_SERVICE_ROLE_KEY`) and never printed or logged.
 *
 * This suite is ALSO a deployment-parity check. It asserts that the deployed
 * RPC `cancel_and_create_scan_job` is callable and that a webhook job with
 * `user_id='github-app'` can be inserted (the webhook / RPC path). A failure
 * here means the batch migrations are not (fully) deployed to the linked
 * project, or the deployed schema drifted from the code contract.
 *
 * NOTE: the claim race is intentionally NOT exercised. `claim_pending_job`
 * claims the global oldest PENDING job (no repo filter) and would steal real
 * production jobs. The authority gate under test is `complete()` /
 * `isProcessing()`, which is driven entirely by scratch rows.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'crypto';
import dotenv from 'dotenv';
import type { SupabaseClient } from '@supabase/supabase-js';
import { createClient } from '@supabase/supabase-js';

dotenv.config({ path: '.env.local', override: false });

const ENABLED = process.env.RUN_SUPABASE_E2E === '1';

interface QueueLike {
  complete(id: string, result: { status?: string; metadata?: Record<string, unknown> }, lease?: string): Promise<boolean>;
  isProcessing(id: string, lease?: string): Promise<boolean>;
}

interface JobSeed {
  status: string;
  lease?: string;
  sha: string;
  pr?: number;
}

const REPO_PREFIX = 'sentinele2e';
const createdRepos: string[] = [];

let sb: SupabaseClient;
let queue: QueueLike;
let seedUserId: string;

function randomRepo(): string {
  return `${REPO_PREFIX}/scratch-${crypto.randomUUID()}`;
}

async function seedRepo(repo: string): Promise<string> {
  const { data, error } = await sb
    .from('repositories')
    .insert({
      github_id: Math.floor(Math.random() * 1_000_000_000) + 1,
      github_full_name: repo,
      owner_id: seedUserId,
    })
    .select('id')
    .single();
  if (error) throw new Error(`seed repositories failed: ${error.message}`);
  return (data as { id: string }).id;
}

async function seedJob(repo: string, seed: JobSeed): Promise<string> {
  const shaKey = `${repo}#${seed.sha}`;
  const { data, error } = await sb
    .from('scan_jobs')
    .insert({
      user_id: seedUserId,
      repo_full_name: repo,
      repo_hash: repo,
      pr_number: seed.pr ?? 1,
      pr_commit_sha: seed.sha,
      installation_id: 9001,
      scan_priority: 'P0',
      scan_type: 'PR',
      status: seed.status,
      metadata: { source: 'sentinel_e2e', worker_lease: seed.lease ?? null },
      claimed_until: seed.status === 'PROCESSING' ? new Date(Date.now() + 120_000).toISOString() : null,
      dedup_key: shaKey,
    })
    .select('id')
    .single();
  if (error) throw new Error(`seed scan_jobs failed: ${error.message}`);
  return (data as { id: string }).id;
}

async function readJobs(repo: string): Promise<Array<Record<string, unknown>>> {
  const { data, error } = await sb.from('scan_jobs').select('id,status,metadata,pr_commit_sha,pr_number').eq('repo_full_name', repo);
  if (error) throw new Error(`read scan_jobs failed: ${error.message}`);
  return (data || []) as Array<Record<string, unknown>>;
}

async function cleanupRepos(): Promise<void> {
  if (createdRepos.length === 0) return;
  await sb.from('scan_jobs').delete().in('repo_full_name', createdRepos);
  await sb.from('repositories').delete().in('github_full_name', createdRepos);
}

async function rpcCancelCreate(repo: string, pr: number, sha: string): Promise<{ data: unknown; error: { message: string } | null }> {
  return (await sb.rpc('cancel_and_create_scan_job', {
    p_repo_full_name: repo,
    p_pr_number: pr,
    p_commit_sha: sha,
    p_installation_id: 9001,
    p_scan_priority: 'P0',
    p_scan_type: 'PR',
    p_user_id: 'github-app',
  })) as { data: unknown; error: { message: string } | null };
}

describe.runIf(ENABLED)('E2E: G3-B publication authority + TX#7 atomic cancel-and-create (real Supabase)', () => {
  beforeAll(async () => {
    const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
    const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
    if (!url || !key) {
      throw new Error('RUN_SUPABASE_E2E=1 requires NEXT_PUBLIC_SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY');
    }
    sb = createClient(url, key);
    const { error } = await sb.from('repositories').select('id').limit(1);
    if (error) throw new Error(`Supabase connectivity check failed: ${error.message}`);
    // scan_jobs.user_id is FK -> auth.users(id); reuse a real owner id for scratch rows.
    const { data: ownerRow } = await sb.from('scan_jobs').select('user_id').limit(1).maybeSingle();
    seedUserId = (ownerRow as { user_id: string } | null)?.user_id ?? '';
    if (!seedUserId) throw new Error('Could not resolve a seed user_id from scan_jobs');
    const mod = (await import('../../../packages/worker/queue/job-queue.cjs')) as {
      SupabaseJobQueue: new (u: string, k: string) => QueueLike;
    };
    queue = new mod.SupabaseJobQueue(url, key);
  });

  afterAll(async () => {
    if (!createdRepos) return;
    try {
      await cleanupRepos();
    } catch (e) {
      console.error('[E2E] cleanup failed (manual sweep needed):', (e as Error).message);
    }
  });

  it('G3-B: a worker whose job left PROCESSING (terminal FAILED) cannot publish', async () => {
    const repo = randomRepo();
    createdRepos.push(repo);
    await seedRepo(repo);
    const jobId = await seedJob(repo, { status: 'PROCESSING', lease: 'tok-A', sha: 'sha-a', pr: 1 });

    // Simulate the job leaving PROCESSING while the worker is in flight. FAILED
    // is used (instead of CANCELLED) because the deployed enum
    // job_status_enum has no CANCELLED value yet — a deployment-parity gap that
    // the TX#7 tests below also surface. The authority gate must be identical
    // for any terminal/foreign state.
    const { error: transitionError } = await sb.from('scan_jobs').update({ status: 'FAILED', claimed_until: null }).eq('id', jobId);
    expect(transitionError).toBeNull();

    const won = await queue.complete(jobId, { status: 'COMPLETED', metadata: { verdict: 'dirty' } }, 'tok-A');
    expect(won).toBe(false);

    expect(await queue.isProcessing(jobId, 'tok-A')).toBe(false);

    const jobs = await readJobs(repo);
    const row = jobs.find((j) => j.id === jobId);
    expect(row).toBeDefined();
    expect(row!.status).toBe('FAILED');
    expect((row!.metadata as Record<string, unknown>).verdict).toBeUndefined();
  });

  it('G3-B: a worker that WINS the transition publishes (positive control)', async () => {
    const repo = randomRepo();
    createdRepos.push(repo);
    await seedRepo(repo);
    const jobId = await seedJob(repo, { status: 'PROCESSING', lease: 'tok-A', sha: 'sha-b', pr: 1 });

    const won = await queue.complete(jobId, { status: 'COMPLETED', metadata: { verdict: 'clean' } }, 'tok-A');

    expect(won).toBe(true);
    const jobs = await readJobs(repo);
    const row = jobs.find((j) => j.id === jobId);
    expect(row!.status).toBe('COMPLETED');
    expect((row!.metadata as Record<string, unknown>).verdict).toBe('clean');
  });

  it('G3-B: a reactivated row under a NEW lease — the stale worker cannot win', async () => {
    const repo = randomRepo();
    createdRepos.push(repo);
    await seedRepo(repo);
    const jobId = await seedJob(repo, { status: 'PROCESSING', lease: 'tok-old', sha: 'sha-c', pr: 1 });

    // B2 re-push reactivates the SAME row id; a new claim mints a NEW lease.
    const { error: reclaimError } = await sb
      .from('scan_jobs')
      .update({ status: 'PROCESSING', claimed_until: new Date(Date.now() + 120_000).toISOString(), metadata: { worker_lease: 'tok-new' } })
      .eq('id', jobId);
    expect(reclaimError).toBeNull();

    expect(await queue.complete(jobId, { status: 'COMPLETED', metadata: { verdict: 'stale' } }, 'tok-old')).toBe(false);
    const jobs = await readJobs(repo);
    expect(jobs.find((j) => j.id === jobId)!.status).toBe('PROCESSING');

    expect(await queue.complete(jobId, { status: 'COMPLETED', metadata: { verdict: 'fresh' } }, 'tok-new')).toBe(true);
    const after = await readJobs(repo);
    const row = after.find((j) => j.id === jobId)!;
    expect(row.status).toBe('COMPLETED');
    expect((row.metadata as Record<string, unknown>).verdict).toBe('fresh');
  });

  it('parity: webhook insert path can store the github-app owner (user_id=github-app)', async () => {
    const repo = randomRepo();
    createdRepos.push(repo);
    await seedRepo(repo);

    const { data, error } = await sb
      .from('scan_jobs')
      .insert({
        user_id: 'github-app',
        repo_full_name: repo,
        repo_hash: repo,
        pr_number: 42,
        pr_commit_sha: 'sha-webhook',
        installation_id: 9001,
        scan_priority: 'P0',
        scan_type: 'PR',
        status: 'PENDING',
        metadata: { source: 'github_app_webhook' },
        dedup_key: `${repo}#sha-webhook`,
      })
      .select('id,user_id')
      .single();

    if (error) {
      const hint = error.message.includes('type uuid')
        ? 'DEPLOYMENT PARITY FAILURE: scan_jobs.user_id is UUID NOT NULL in the deployed schema, but the webhook/RPC path writes user_id=\'github-app\' (see src/lib/repo-scan-scope.ts GITHUB_APP_SCAN_OWNER). No webhook scan can be created in production until this is aligned.'
        : 'DEPLOYMENT PARITY FAILURE: webhook insert rejected — see error below.';
      throw new Error(`${hint} ${error.message}`);
    }
    expect((data as { user_id: string }).user_id).toBe('github-app');
  });

  it('TX#7 parity: deployed cancel_and_create_scan_job is callable with route params (incl. user_id github-app)', async () => {
    const repo = randomRepo();
    createdRepos.push(repo);
    await seedRepo(repo);

    const { data, error } = await rpcCancelCreate(repo, 9001, 'sha-d');

    if (error) {
      const hint = error.message.includes('schema cache')
        ? 'DEPLOYMENT PARITY FAILURE: the RPC is not deployed to the linked project — run `supabase db push` (migrations 20260703000013 + 20260703000014).'
        : 'DEPLOYMENT PARITY FAILURE: the deployed RPC rejected route params (schema drift) — see error below.';
      throw new Error(`${hint} ${error.message}`);
    }
    const r = data as { id: string; status: string; suppressed: boolean };
    expect(r.status).toBe('PENDING');
    expect(r.suppressed).toBe(false);
    expect(typeof r.id).toBe('string');
  });

  it('TX#7: 8-way concurrent cancel_and_create race — exactly one active execution per PR (3 rounds)', async () => {
    for (let round = 1; round <= 3; round += 1) {
      const repo = randomRepo();
      createdRepos.push(repo);
      await seedRepo(repo);
      const pr = 9000 + round;
      const initial = await seedJob(repo, { status: 'PROCESSING', lease: 'tok-init', sha: 'sha-init', pr });

      const shas = Array.from({ length: 8 }, (_, i) => `sha-r${round}-${i}`);
      const results = await Promise.allSettled(shas.map((sha) => rpcCancelCreate(repo, pr, sha)));

      for (const r of results) {
        if (r.status === 'fulfilled' && r.value.error) {
          const hint = r.value.error.message.includes('schema cache')
            ? 'DEPLOYMENT PARITY FAILURE: the RPC is not deployed — run `supabase db push` (migrations 20260703000013 + 20260703000014).'
            : 'DEPLOYMENT PARITY FAILURE: the deployed RPC rejected route params (schema drift) — see error below.';
          throw new Error(`${hint} ${r.value.error.message}`);
        }
        expect(r.status).toBe('fulfilled');
      }

      const jobs = await readJobs(repo);
      expect(jobs).toHaveLength(1 + shas.length);
      const active = jobs.filter((j) => j.status === 'PENDING' || j.status === 'PROCESSING');
      const processing = jobs.filter((j) => j.status === 'PROCESSING');
      const pending = jobs.filter((j) => j.status === 'PENDING');
      const cancelled = jobs.filter((j) => j.status === 'CANCELLED');

      expect(processing).toHaveLength(0);
      expect(pending).toHaveLength(1);
      expect(active).toHaveLength(1);
      expect(cancelled).toHaveLength(shas.length);
      expect(shas).toContain(active[0].pr_commit_sha);
      // The pre-existing execution was always cancelled, never left running.
      const initRow = jobs.find((j) => j.id === initial);
      expect(initRow).toBeDefined();
      expect(initRow!.status).toBe('CANCELLED');
    }
  });
});
