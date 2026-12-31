import { NextRequest, NextResponse } from 'next/server';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { verifyWebhookPayload, storeInstallation, removeInstallation, getInstallationRepos, determineScanPriority, resolveInstallationOwner, writeInstallationRepository, removeInstallationRepositories } from '@/lib/github-app';

interface WebhookPayload {
  action?: string;
  installation?: {
    id: number;
    account: { id: number; login: string; type: string };
    repository_selection?: string;
    permissions?: Record<string, unknown>;
  };
  sender?: { id?: number };
  repositories_added?: Array<{ id: number; full_name: string; private: boolean; default_branch?: string }>;
  repositories_removed?: Array<{ id: number; full_name?: string }>;
  repository?: {
    id: number;
    full_name: string;
    private: boolean;
    default_branch: string;
  };
  ref?: string;
  head_commit?: {
    id?: string;
    message?: string;
    timestamp?: string;
    author?: { name?: string; email?: string };
  };
  pusher?: { name?: string };
  compare?: string;
  pull_request?: {
    number: number;
    head: { sha: string };
    base?: { ref?: string };
    user?: { id?: number; login?: string };
  };
}

function getSupabaseAdmin() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) return null;
  return createClient(url, key);
}

async function registerRepos(installationId: number): Promise<void> {
  const supabase = getSupabaseAdmin();
  if (!supabase) return;
  // P0.2 (commit 1): App repository rows belong to the installation's tenant
  // (app_installations.billing_user_id). Unlinked installations are skipped —
  // never write an ownerless repository.
  const ownerId = await resolveInstallationOwner(installationId);
  if (!ownerId) {
    console.warn(`[GITHUB-APP-WEBHOOK] Installation ${installationId} has no billing_user_id; skipping repository registration (fail closed)`);
    return;
  }
  try {
    const repos = await getInstallationRepos(installationId);
    for (const repo of repos) {
      await writeInstallationRepository(supabase, ownerId, installationId, repo);
    }
    console.log(`[GITHUB-APP-WEBHOOK] Registered ${repos.length} repos for installation ${installationId}`);
  } catch (err) {
    console.error('[GITHUB-APP-WEBHOOK] Failed to register repos:', err);
  }
}

async function removeRepos(installationId: number, repoIds: number[]): Promise<void> {
  // P0.2 (commit 1): scope the delete to the installation. A github_id-only
  // delete removes every tenant's row for those repos once per-owner rows exist.
  const supabase = getSupabaseAdmin();
  if (!supabase) {
    console.warn(`[GITHUB-APP-WEBHOOK] Supabase admin unavailable; skipping repo removal`);
    return;
  }
  await removeInstallationRepositories(supabase, installationId, repoIds);
}

async function createScanJob(
  supabase: SupabaseClient,
  installationId: number,
  repoFullName: string,
  prNumber: number,
  commitSha: string,
  baseBranch: string,
): Promise<{ error?: string } | null> {
  const dedupKey = `${repoFullName}#${commitSha}`;
  const priority = determineScanPriority(baseBranch);

  const { data: existing, error: selectError } = await supabase
    .from('scan_jobs')
    .select('id, status')
    .eq('dedup_key', dedupKey)
    .maybeSingle();
  if (selectError) return { error: `dedup lookup failed: ${selectError.message}` };

  // Only a live scan (PENDING/PROCESSING/COMPLETED) dedupes. A CANCELLED/FAILED
  // row must never suppress a re-pushed SHA (verdict-suppression hole).
  const ACTIVE_STATUSES = ['PENDING', 'PROCESSING', 'COMPLETED'];
  if (existing && ACTIVE_STATUSES.includes(existing.status)) {
    console.log(`[GITHUB-APP-WEBHOOK] Duplicate PR scan skipped: ${dedupKey}`);
    return null;
  }

  // P0.4: attribute via (github_full_name AND installation_id). Resolving by
  // github_full_name alone could attach the App's scan_job to another tenant's
  // repository row. Ambiguous matches fail closed instead of guessing.
  let repoHash: string | null = null;
  const { data: repoRows, error: repoError } = await supabase
    .from('repositories')
    .select('id')
    .eq('github_full_name', repoFullName)
    .eq('installation_id', installationId)
    .limit(2);
  if (repoError) return { error: `repo lookup failed: ${repoError.message}` };
  if (repoRows && repoRows.length > 1) {
    return { error: `ambiguous repository attribution for ${repoFullName}` };
  }
  if (repoRows && repoRows.length === 1) {
    repoHash = repoRows[0].id;
  }

  const jobPayload = {
    user_id: 'github-app',
    repo_full_name: repoFullName,
    repo_hash: repoHash,
    pr_number: prNumber,
    pr_commit_sha: commitSha,
    installation_id: installationId,
    scan_priority: priority,
    scan_type: 'PR',
    status: 'PENDING',
    metadata: { source: 'github_app_webhook', event: 'pull_request' },
  };

  if (existing) {
    // dedup_key is UNIQUE, so reactivate the CANCELLED/FAILED row in place.
    const { error: updateError } = await supabase
      .from('scan_jobs')
      .update({ ...jobPayload, claimed_until: null, error_message: null, updated_at: new Date().toISOString() })
      .eq('id', existing.id);
    if (updateError) return { error: `reactivation failed: ${updateError.message}` };
    console.log(`[GITHUB-APP-WEBHOOK] Reactivated scan_job for re-push: ${dedupKey}`);
    return null;
  }

  const { error: insertError } = await supabase.from('scan_jobs').insert({ ...jobPayload, dedup_key: dedupKey });
  if (insertError) return { error: `insert failed: ${insertError.message}` };

  console.log(`[GITHUB-APP-WEBHOOK] Created scan_job: ${repoFullName}#${prNumber} (priority: ${priority})`);
  return null;
}

async function cancelExistingJobs(supabase: SupabaseClient, repoFullName: string, prNumber: number): Promise<{ error?: string } | null> {
  const { error } = await supabase
    .from('scan_jobs')
    .update({ status: 'CANCELLED', updated_at: new Date().toISOString() })
    .eq('repo_full_name', repoFullName)
    .eq('pr_number', prNumber)
    .in('status', ['PENDING', 'PROCESSING']);
  if (error) return { error: `cancel failed: ${error.message}` };
  return null;
}

// A push to the default branch = a new production version reaches the pipeline.
// The worker clones the default branch (no pr_number), so scan_type VERSION maps
// to the existing infra with zero schema changes to the detection pipeline.
async function registerVersionPush(
  supabase: SupabaseClient,
  installationId: number,
  repoFullName: string,
  defaultBranch: string,
  ref: string,
  headSha: string,
  commitMessage: string,
  pusherName: string,
): Promise<{ error?: string } | null> {
  const branchRef = `refs/heads/${defaultBranch}`;
  if (ref !== branchRef) {
    console.log(`[GITHUB-APP-WEBHOOK] Ignoring non-default push ${ref} (tracking ${branchRef} only)`);
    return null;
  }
  if (!headSha) return { error: 'push without head commit' };

  const dedupKey = `${repoFullName}#version#${headSha}`;
  const { data: existing, error: selectError } = await supabase
    .from('scan_jobs')
    .select('id, status')
    .eq('dedup_key', dedupKey)
    .maybeSingle();
  if (selectError) return { error: `version dedup lookup failed: ${selectError.message}` };

  const ACTIVE_STATUSES = ['PENDING', 'PROCESSING', 'COMPLETED'];
  if (existing && ACTIVE_STATUSES.includes(existing.status)) {
    console.log(`[GITHUB-APP-WEBHOOK] Version ${headSha.slice(0, 7)} already tracked (${existing.status})`);
    return null;
  }

  let repoHash: string | null = null;
  const { data: repoRows, error: repoError } = await supabase
    .from('repositories')
    .select('id')
    .eq('github_full_name', repoFullName)
    .eq('installation_id', installationId)
    .limit(2);
  if (repoError) return { error: `version repo lookup failed: ${repoError.message}` };
  if (repoRows && repoRows.length === 1) {
    repoHash = repoRows[0].id;
  }

  const meta = {
    source: 'github_app_webhook',
    event: 'push',
    version_sha: headSha,
    commit_message: (commitMessage || '').slice(0, 500),
    pushed_by: pusherName || 'unknown',
    branch: defaultBranch,
  };

  if (existing) {
    const { error: updateError } = await supabase
      .from('scan_jobs')
      .update({
        user_id: 'github-app',
        repo_full_name: repoFullName,
        repo_hash: repoHash,
        pr_commit_sha: headSha,
        installation_id: installationId,
        scan_priority: 'P2',
        scan_type: 'VERSION',
        status: 'PENDING',
        metadata: meta,
        claimed_until: null,
        error_message: null,
        updated_at: new Date().toISOString(),
      })
      .eq('id', existing.id);
    if (updateError) return { error: `version reactivation failed: ${updateError.message}` };
    console.log(`[GITHUB-APP-WEBHOOK] Reactivated version scan_job: ${dedupKey}`);
    return null;
  }

  const { error: insertError } = await supabase.from('scan_jobs').insert({
    user_id: 'github-app',
    repo_full_name: repoFullName,
    repo_hash: repoHash,
    pr_number: null,
    pr_commit_sha: headSha,
    installation_id: installationId,
    scan_priority: 'P2',
    scan_type: 'VERSION',
    status: 'PENDING',
    metadata: meta,
    dedup_key: dedupKey,
  });
  if (insertError) return { error: `version insert failed: ${insertError.message}` };

  console.log(`[GITHUB-APP-WEBHOOK] Registered production version ${headSha.slice(0, 7)} on ${repoFullName} (${defaultBranch})`);
  return null;
}

export async function POST(request: NextRequest) {
  const signature = request.headers.get('x-hub-signature-256');
  const event = request.headers.get('x-github-event');
  const deliveryId = request.headers.get('x-github-delivery');

  if (!event || !deliveryId) {
    return NextResponse.json({ error: 'Missing GitHub webhook headers' }, { status: 400 });
  }

  const rawBody = await request.text();

  if (!verifyWebhookPayload(rawBody, signature)) {
    return NextResponse.json({ error: 'Invalid signature' }, { status: 401 });
  }

  let payload: WebhookPayload;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return NextResponse.json({ error: 'Invalid JSON payload' }, { status: 400 });
  }

  const supabase = getSupabaseAdmin();

  if (event === 'installation') {
    const action = payload.action;
    const installation = payload.installation;
    if (!installation) {
      return NextResponse.json({ error: 'Missing installation context' }, { status: 400 });
    }

    if (action === 'created') {
      const senderGitHubId = payload.sender?.id || null;

      await storeInstallation({
        id: installation.id,
        accountId: installation.account.id,
        accountLogin: installation.account.login,
        accountType: installation.account.type,
        repoSelection: installation.repository_selection || 'all',
        permissions: installation.permissions || {},
        installedBy: senderGitHubId,
      });

      // Link installation to the Sentinel profile (single source of truth for billing)
      if (senderGitHubId && supabase) {
        const { data: profile } = await supabase
          .from('profiles')
          .select('id')
          .eq('github_id', senderGitHubId)
          .maybeSingle();
        if (profile) {
          await supabase.from('app_installations').update({ billing_user_id: profile.id }).eq('id', installation.id);
        }
      }

      await registerRepos(installation.id);
      console.log(`[GITHUB-APP-WEBHOOK] Installation created: ${installation.account.login} (id: ${installation.id}, installed_by: ${senderGitHubId || 'unknown'})`);
    } else if (action === 'deleted') {
      await removeInstallation(installation.id);
      console.log(`[GITHUB-APP-WEBHOOK] Installation deleted: ${installation.id}`);
    }

    return NextResponse.json({ ok: true });
  }

  if (event === 'installation_repositories') {
    const action = payload.action;
    const installation = payload.installation;
    if (!installation) {
      return NextResponse.json({ error: 'Missing installation context' }, { status: 400 });
    }

    if (action === 'added' && payload.repositories_added) {
      const supabase2 = getSupabaseAdmin();
      const ownerId = await resolveInstallationOwner(installation.id);
      if (supabase2 && ownerId) {
        for (const repo of payload.repositories_added) {
          await writeInstallationRepository(
            supabase2,
            ownerId,
            installation.id,
            { id: repo.id, fullName: repo.full_name, private: repo.private, defaultBranch: repo.default_branch || 'main' },
          );
        }
      } else {
        console.warn(`[GITHUB-APP-WEBHOOK] installation_repositories.added: installation ${installation.id} has no resolvable owner (fail closed)`);
      }
    } else if (action === 'removed' && payload.repositories_removed) {
      await removeRepos(installation.id, payload.repositories_removed.map((r: { id: number }) => r.id));
    }

    return NextResponse.json({ ok: true });
  }

  if (event === 'pull_request') {
    const action = payload.action;
    const pr = payload.pull_request;
    const repo = payload.repository;
    const installation = payload.installation;

    if (!installation) {
      return NextResponse.json({ error: 'Missing installation context' }, { status: 400 });
    }

    if (action === 'opened' || action === 'synchronize' || action === 'reopened' || action === 'ready_for_review') {
      if (!pr || !repo) {
        return NextResponse.json({ error: 'Missing PR or repo data' }, { status: 400 });
      }

      if (!supabase) {
        return NextResponse.json({ error: 'Supabase admin unavailable' }, { status: 500 });
      }

      if (action === 'synchronize') {
        // TX#7: cancel + create atomically in one RPC (single active execution
        // per PR). Fail closed: a failed cancel must never be followed by a new
        // insert that double-scans the PR.
        const { error: rpcError } = await supabase.rpc('cancel_and_create_scan_job', {
          p_repo_full_name: repo.full_name,
          p_pr_number: pr.number,
          p_commit_sha: pr.head.sha,
          p_installation_id: installation.id,
          p_scan_priority: determineScanPriority(pr.base?.ref || 'main'),
          p_scan_type: 'PR',
          p_user_id: 'github-app',
        });
        if (rpcError) {
          console.error('[GITHUB-APP-WEBHOOK] cancel_and_create_scan_job failed:', rpcError.message);
          return NextResponse.json({ error: 'Failed to schedule scan' }, { status: 500 });
        }
        console.log(`[GITHUB-APP-WEBHOOK] Scheduled scan for ${repo.full_name}#${pr.number}@${pr.head.sha}`);
      } else {
        const createError = await createScanJob(
          supabase,
          installation.id,
          repo.full_name,
          pr.number,
          pr.head.sha,
          pr.base?.ref || 'main',
        );
        if (createError) {
          console.error('[GITHUB-APP-WEBHOOK] createScanJob failed:', createError.error);
          return NextResponse.json({ error: 'Failed to schedule scan' }, { status: 500 });
        }
      }
    } else if (action === 'closed') {
      if (supabase && repo && pr) {
        const cancelError = await cancelExistingJobs(supabase, repo.full_name, pr.number);
        if (cancelError) {
          console.error('[GITHUB-APP-WEBHOOK] cancelExistingJobs failed:', cancelError.error);
          return NextResponse.json({ error: 'Failed to cancel scans' }, { status: 500 });
        }
      }
    }

    return NextResponse.json({ ok: true });
  }

  if (event === 'push') {
    const installation = payload.installation;
    const repository = payload.repository;
    if (supabase && installation && repository) {
      const pushError = await registerVersionPush(
        supabase,
        installation.id,
        repository.full_name,
        repository.default_branch,
        payload.ref || '',
        payload.head_commit?.id || '',
        payload.head_commit?.message || '',
        payload.pusher?.name || '',
      );
      if (pushError) {
        console.error('[GITHUB-APP-WEBHOOK] registerVersionPush failed:', pushError.error);
        return NextResponse.json({ error: 'Failed to register version' }, { status: 500 });
      }
    }
    return NextResponse.json({ ok: true });
  }

  if (event === 'check_suite') {
    return NextResponse.json({ ok: true });
  }

  return NextResponse.json({ ok: true });
}
