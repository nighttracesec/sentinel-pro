import { NextRequest, NextResponse } from 'next/server';
import { randomId } from '@/lib/local-db';
import crypto from 'crypto';
import { listUserRepos } from '@/lib/github';
import { getAuthUser, checkReposLimit, getLocalUserPlan } from '@/lib/plan-gate';
import { getCapabilities } from '@/utils/planFeatures';
import { GitHubRepo } from '@/types';
import { csrfGuard } from '@/lib/csrf';
import { incrementApiCall } from '@/lib/usage-meter';
import { findOwnedRepo, upsertRepository, getRepositoryById } from '@/lib/db/stores/repositories-store';

export async function GET() {
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required. Run gh auth login first.' }, { status: 401 });
  }

  await incrementApiCall(user.subjectId);

  try {
    const repos: GitHubRepo[] = await listUserRepos();
    const plan = await getLocalUserPlan(user.subjectId);
    const caps = getCapabilities(plan);
    return NextResponse.json({ repos, plan, max_repos: caps.MAX_REPOS });
  } catch (error: unknown) {
    console.error('[REPOS] GET error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  const { repoFullName } = await request.json();

  if (!repoFullName || typeof repoFullName !== 'string') {
    return NextResponse.json({ error: 'Invalid repository name' }, { status: 400 });
  }

  await incrementApiCall(user.subjectId);

  const limitCheck = await checkReposLimit(user.subjectId);
  if (!limitCheck.allowed) {
    return NextResponse.json({
      error: `Repo limit reached (${limitCheck.current}/${limitCheck.max}). Upgrade your plan to add more repositories.`,
      current: limitCheck.current,
      max: limitCheck.max,
    }, { status: 403 });
  }

  try {
    const existing = await findOwnedRepo(repoFullName, user.subjectId);
    if (existing) {
      return NextResponse.json({ id: existing.id, github_full_name: repoFullName });
    }

    const id = randomId();
    // Use a hash of the full name as a stable unique github_id instead of 0 (which causes UNIQUE constraint conflicts)
    const githubId = Math.abs(crypto.createHash('md5').update(repoFullName).digest().readInt32BE(0));
    // P0.2 (commit 1): use the PERSISTED id. If another tenant claimed this repo
    // (github_id), fail closed instead of returning a phantom repo_hash.
    const persistedId = await upsertRepository({
      id,
      github_id: githubId,
      github_full_name: repoFullName,
      owner_id: user.subjectId,
      visibility: 'PUBLIC',
    });
    if (persistedId === null) {
      return NextResponse.json({ error: 'Repository already claimed by another tenant' }, { status: 409 });
    }

    const data = await getRepositoryById(String(persistedId));
    return NextResponse.json(data);
  } catch (error: unknown) {
    console.error('[REPOS] POST error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
