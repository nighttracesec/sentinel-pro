import crypto from 'crypto';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { getSupabaseAdmin } from '@/lib/admin';

const GITHUB_API_URL = 'https://api.github.com';

function getAppId(): string {
  const id = process.env.GITHUB_APP_ID;
  if (!id) throw new Error('GITHUB_APP_ID not set');
  return id;
}

function getPrivateKey(): string {
  const key = process.env.GITHUB_APP_PRIVATE_KEY;
  if (!key) throw new Error('GITHUB_APP_PRIVATE_KEY not set');
  return key.replace(/\\n/g, '\n');
}

function getWebhookSecret(): string {
  const secret = process.env.GITHUB_APP_WEBHOOK_SECRET;
  if (!secret) throw new Error('GITHUB_APP_WEBHOOK_SECRET not set');
  return secret;
}

function base64URLEncode(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function sha256(data: string): Buffer {
  return crypto.createHash('sha256').update(data).digest();
}

function rs256Sign(payload: string, key: string): string {
  const sign = crypto.createSign('RSA-SHA256');
  sign.update(payload);
  sign.end();
  return sign.sign(key, 'base64');
}

export function generateJWT(appId?: string, privateKey?: string): string {
  const id = appId || getAppId();
  const key = privateKey || getPrivateKey();
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = {
    iat: now - 60,
    exp: now + 600,
    iss: id,
  };
  const headerEnc = base64URLEncode(Buffer.from(JSON.stringify(header)));
  const payloadEnc = base64URLEncode(Buffer.from(JSON.stringify(payload)));
  const signature = rs256Sign(`${headerEnc}.${payloadEnc}`, key);
  return `${headerEnc}.${payloadEnc}.${base64URLEncode(Buffer.from(signature, 'base64'))}`;
}

export async function getInstallationToken(installationId: number): Promise<string> {
  const jwt = generateJWT();
  const res = await fetch(`${GITHUB_API_URL}/app/installations/${installationId}/access_tokens`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${jwt}`,
      Accept: 'application/vnd.github.v3+json',
    },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(`Failed to get installation token: ${err.message || res.statusText}`);
  }
  const data = await res.json();
  return data.token;
}

export async function getInstallationRepos(installationId: number): Promise<{ id: number; fullName: string; private: boolean; defaultBranch: string }[]> {
  const token = await getInstallationToken(installationId);
  const res = await fetch(`${GITHUB_API_URL}/installation/repositories`, {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github.v3+json',
    },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(`Failed to list repos: ${err.message || res.statusText}`);
  }
  const data = (await res.json()) as { repositories: Array<{ id: number; full_name: string; private: boolean; default_branch: string }> };
  return data.repositories.map((r) => ({
    id: r.id,
    fullName: r.full_name,
    private: r.private,
    defaultBranch: r.default_branch,
  }));
}

export function verifyWebhookPayload(payload: string, signature: string | null, secret?: string): boolean {
  if (!signature) return false;
  const sigAlgo = process.env.GITHUB_APP_WEBHOOK_SECRET || secret;
  if (!sigAlgo) return false;
  const hmac = crypto.createHmac('sha256', sigAlgo);
  hmac.update(payload, 'utf8');
  const digest = `sha256=${hmac.digest('hex')}`;
  try {
    return crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(signature));
  } catch {
    return false;
  }
}

export async function createCheckRun(
  installationId: number,
  repoFullName: string,
  sha: string,
  options: { name: string; status?: 'queued' | 'in_progress' | 'completed'; conclusion?: string; output?: { title: string; summary: string; text?: string } }
): Promise<number> {
  const token = await getInstallationToken(installationId);
  const body: Record<string, unknown> = {
    name: options.name,
    head_sha: sha,
    status: options.status || 'queued',
  };
  if (options.conclusion) body.conclusion = options.conclusion;
  if (options.output) body.output = options.output;
  const res = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}/check-runs`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github.v3+json',
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(`Failed to create check run: ${err.message || res.statusText}`);
  }
  const data = await res.json();
  return data.id;
}

export async function updateCheckRun(
  installationId: number,
  repoFullName: string,
  checkRunId: number,
  options: { status?: 'queued' | 'in_progress' | 'completed'; conclusion?: string; output?: { title: string; summary: string; text?: string } }
): Promise<void> {
  const token = await getInstallationToken(installationId);
  const body: Record<string, unknown> = {};
  if (options.status) body.status = options.status;
  if (options.conclusion) body.conclusion = options.conclusion;
  if (options.output) body.output = options.output;
  const res = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}/check-runs/${checkRunId}`, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github.v3+json',
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(`Failed to update check run: ${err.message || res.statusText}`);
  }
}

export function determineScanPriority(baseBranch: string | null | undefined): string {
  if (!baseBranch) return 'P2';
  const branch = baseBranch.toLowerCase();
  if (['main', 'master', 'production'].includes(branch)) return 'P0';
  if (branch === 'develop' || branch === 'dev' || branch === 'staging' || branch.startsWith('release/')) return 'P1';
  if (branch.startsWith('feature/') || branch.startsWith('chore/') || branch.startsWith('dependabot/')) return 'P2';
  return 'P2';
}

export async function storeInstallation(installation: {
  id: number;
  accountId: number;
  accountLogin: string;
  accountType: string;
  repoSelection: string;
  permissions: Record<string, unknown>;
  installedBy?: number | null;
}): Promise<void> {
  const supabase = getSupabaseAdmin();
  await supabase.from('app_installations').upsert({
    id: installation.id,
    account_id: installation.accountId,
    account_login: installation.accountLogin,
    account_type: installation.accountType,
    repo_selection: installation.repoSelection,
    permissions: installation.permissions,
    installed_by: installation.installedBy || null,
    updated_at: new Date().toISOString(),
  }, { onConflict: 'id' });
}

export async function removeInstallation(installationId: number): Promise<void> {
  const supabase = getSupabaseAdmin();
  await supabase.from('app_installations').delete().eq('id', installationId);
}

export async function listInstallations(): Promise<Array<Record<string, unknown>>> {
  const supabase = getSupabaseAdmin();
  const { data } = await supabase.from('app_installations').select('*').order('created_at', { ascending: false });
  return (data || []) as Array<Record<string, unknown>>;
}

/**
 * P0.2 (commit 1) — canonical owner of a GitHub App installation.
 *
 * `app_installations.billing_user_id` is the tenant that owns the installation
 * (set from the linked Sentinel profile on `installation.created`). It is the
 * ONLY acceptable `owner_id` for App-created repository rows. Returns null when
 * the installation is not yet linked — callers MUST fail closed (never write an
 * ownerless repository).
 */
export async function resolveInstallationOwner(installationId: number): Promise<string | null> {
  const supabase = getSupabaseAdmin();
  if (!supabase) return null;
  const { data } = await supabase
    .from('app_installations')
    .select('billing_user_id')
    .eq('id', installationId)
    .maybeSingle();
  return (data?.billing_user_id as string | undefined) || null;
}

export interface InstallationRepositoryInput {
  id: number;
  fullName: string;
  private: boolean;
  defaultBranch: string;
}

/**
 * P0.2 (commit 1) — write ONE App-owned repository row.
 *
 * Rules:
 *  - owner_id = the resolved installation owner (never empty).
 *  - tenant-row resolution by (owner_id, github_id) FIRST; never key on
 *    github_id alone (that would cross-tenant mutate another tenant's row).
 *  - reuse the existing row id when the tenant already owns it (same
 *    (owner_id, github_id) -> stable id -> stable repo_hash).
 *  - fail CLOSED when the row cannot be written for this tenant: no fabricating
 *    a phantom id, no stealing another tenant's row.
 *  - tolerance for the pre-composite live schema: a legacy unowned row of this
 *    installation (owner_id NULL, created before commit 1) is claimed; anything
 *    else is refused and logged.
 */
export async function writeInstallationRepository(
  supabase: SupabaseClient,
  ownerId: string,
  installationId: number,
  repo: InstallationRepositoryInput,
): Promise<void> {
  const payload = {
    owner_id: ownerId,
    github_id: repo.id,
    github_full_name: repo.fullName,
    installation_id: installationId,
    visibility: repo.private ? 'PRIVATE' : 'PUBLIC',
  };

  const { data: owned } = await supabase
    .from('repositories')
    .select('id')
    .eq('owner_id', ownerId)
    .eq('github_id', repo.id)
    .maybeSingle();
  if (owned) {
    const { error } = await supabase
      .from('repositories')
      .update({ github_full_name: repo.fullName, installation_id: installationId, visibility: payload.visibility })
      .eq('id', owned.id);
    if (error) console.warn(`[GITHUB-APP] repo ${repo.fullName} update failed: ${error.message}`);
    return;
  }

  const { error: insertError } = await supabase.from('repositories').insert(payload);
  if (!insertError) return;

  // Live schema still enforces UNIQUE(github_id). Claim a legacy unowned row of
  // this installation if one exists (owner_id NULL from deployments pre-commit).
  const { data: orphan } = await supabase
    .from('repositories')
    .select('id')
    .is('owner_id', null)
    .eq('installation_id', installationId)
    .eq('github_id', repo.id)
    .maybeSingle();
  if (orphan) {
    const { error: claimError } = await supabase.from('repositories').update({ owner_id: ownerId }).eq('id', orphan.id);
    if (claimError) console.warn(`[GITHUB-APP] repo ${repo.fullName} claim failed: ${claimError.message}`);
    return;
  }

  console.warn(`[GITHUB-APP] repo ${repo.fullName} refused: no writable tenant-owned row (fail closed). Reason: ${insertError.message}`);
}

/**
 * P0.2 (commit 1) — remove a tenants' repository rows for an installation.
 * MUST be scoped by installation_id: a bare `.delete().in('github_id')` removes
 * every tenant's row for those repos once per-owner rows exist.
 */
export async function removeInstallationRepositories(supabase: SupabaseClient, installationId: number, repoIds: number[]): Promise<void> {
  if (!supabase || repoIds.length === 0) return;
  await supabase.from('repositories').delete().eq('installation_id', installationId).in('github_id', repoIds);
}

export async function getAppSlug(): Promise<string | null> {
  const jwt = generateJWT();
  const res = await fetch(`${GITHUB_API_URL}/app`, {
    headers: {
      Authorization: `Bearer ${jwt}`,
      Accept: 'application/vnd.github.v3+json',
    },
  });
  if (!res.ok) return null;
  const data = await res.json();
  return data.slug || null;
}
