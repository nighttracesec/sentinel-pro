/**
 * Sentinel: GitHub API Client
 */

import { GitHubRepo } from '@/types';

const GITHUB_API_URL = 'https://api.github.com';

interface GHRawRepo {
  id: number;
  name: string;
  full_name: string;
  description: string;
  private: boolean;
  default_branch: string;
  html_url: string;
  updated_at: string;
  language?: string;
  open_issues_count: number;
}

/**
 * Lists the repositories for the authenticated user
 */
export async function listUserRepos(token?: string): Promise<GitHubRepo[]> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github.v3+json',
  };
  if (token) headers['Authorization'] = `token ${token}`;

  const response = await fetch(`${GITHUB_API_URL}/user/repos?sort=updated&per_page=100`, { headers });

  if (!response.ok) {
    const error = await response.json() as { message?: string };
    throw new Error(error.message || 'Failed to fetch repositories');
  }

  const data = await response.json() as GHRawRepo[];
  return data.map((repo) => ({
    id: repo.id,
    name: repo.name,
    fullName: repo.full_name,
    description: repo.description,
    visibility: repo.private ? 'PRIVATE' : 'PUBLIC',
    defaultBranch: repo.default_branch,
    url: repo.html_url,
    updatedAt: repo.updated_at,
    language: repo.language,
    openIssues: repo.open_issues_count,
  }));
}

/**
 * Fetches the content of a specific file from a repository
 */
export async function getFileContent(token: string | undefined, repoFullName: string, filePath: string): Promise<string> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github.v3.raw',
  };
  if (token) headers['Authorization'] = `token ${token}`;

  const response = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}/contents/${filePath}`, { headers });

  if (!response.ok) {
    throw new Error(`Failed to fetch file content: ${filePath}`);
  }

  return response.text();
}

/**
 * Fetches the files changed in a Pull Request
 */
export async function getPRFiles(token: string | undefined, repoFullName: string, prNumber: number): Promise<{ filename: string, raw_url: string }[]> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github.v3+json',
  };
  if (token) headers['Authorization'] = `token ${token}`;

  const response = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}/pulls/${prNumber}/files?per_page=100`, { headers });

  if (!response.ok) {
    throw new Error(`Failed to fetch PR files for PR #${prNumber}`);
  }

  return response.json();
}

/**
 * Fetches the default branch tree for the repository (recursive)
 * Auto-detects the default branch (master/main/etc) from the repo metadata.
 */
export async function getRepoTree(token: string | undefined, repoFullName: string, defaultBranch?: string): Promise<{ path: string, type: string, url: string }[]> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github.v3+json',
  };
  if (token) headers['Authorization'] = `token ${token}`;

  // Auto-detect the default branch if not provided
  let branch = defaultBranch;
  if (!branch) {
    const repoRes = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}`, { headers });
    if (repoRes.ok) {
      const repoData = await repoRes.json();
      branch = repoData.default_branch || 'master';
    } else {
      branch = 'master';
    }
  }

  const response = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}/git/trees/${branch}?recursive=1`, { headers });

  if (!response.ok) {
    console.error(`[Sentinel] getRepoTree failed: ${response.status} for ${repoFullName}@${branch}`);
    return [];
  }

  const data = await response.json();
  const tree = data.tree || [];
  console.log(`[Sentinel] getRepoTree: Found ${tree.length} files in ${repoFullName}@${branch}`);
  return tree;
}

/**
 * Fetches the content of a file from a raw GitHub URL
 */
export async function getRawFileContent(token: string | undefined, rawUrl: string): Promise<string> {
  const headers: Record<string, string> = {};
  if (token) headers['Authorization'] = `token ${token}`;

  const response = await fetch(rawUrl, { headers });

  if (!response.ok) {
    throw new Error(`Failed to fetch raw file content`);
  }

  return response.text();
}

/**
 * Verify that the authenticated user has access to a repository.
 * Uses GET /repos/{fullName} - returns { id, full_name } on success, throws on failure.
 */
export async function verifyRepoAccess(token: string | undefined, repoFullName: string): Promise<{ id: number; fullName: string; visibility: string }> {
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github.v3+json',
  };
  if (token) headers['Authorization'] = `token ${token}`;

  const response = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}`, { headers });

  if (!response.ok) {
    if (response.status === 404) {
      throw new Error('Repository not found or not owned by you');
    }
    throw new Error(`GitHub API error: ${response.status}`);
  }

  const data = await response.json() as { id: number; full_name: string; private: boolean };
  return { id: data.id, fullName: data.full_name, visibility: data.private ? 'PRIVATE' : 'PUBLIC' };
}

/**
 * Dispatches a GitHub Actions workflow (The Sentinel Sandbox)
 */
export async function dispatchSandbox(token: string, repoFullName: string, inputs: Record<string, string>): Promise<boolean> {
  const response = await fetch(`${GITHUB_API_URL}/repos/${repoFullName}/actions/workflows/sentinel-sandbox.yml/dispatches`, {
    method: 'POST',
    headers: {
      Authorization: `token ${token}`,
      Accept: 'application/vnd.github.v3+json',
    },
    body: JSON.stringify({
      ref: 'master', // or the default branch
      inputs,
    }),
  });

  if (!response.ok) {
    const error = await response.json() as { message?: string };
    throw new Error(error.message || 'Failed to dispatch sandbox');
  }

  return true;
}
