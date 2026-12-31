/**
 * F6 regression — Cross-tenant authorization on scan result APIs.
 *
 * POST /api/scan/diff and POST /api/scan/correlate must gate every scan_jobs
 * read behind the canonical Sentinel ownership authority:
 *   - repo_full_name → resolveOwnedRepo(repo, subjectId)
 *   - repo_hash      → findOwnedRepoById(repoHash, subjectId)
 *
 * Invariant matrix (same for both endpoints):
 *
 *               repo A      repo B     hash A     hash B
 * Tenant A       200         403        200        403
 * Tenant B       403         200        403        200
 * No auth        401         401        401        401
 *
 * The gate must reject BEFORE any scan_jobs query: an unauthorized A→B request
 * must never reach getSupabaseAdmin, and the 403 body must be identical for
 * unknown and not-owned repos (no existence oracle, no data leak).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as scanDiffPOST } from '../../app/api/scan/diff/route';
import { POST as scanCorrelatePOST } from '../../app/api/scan/correlate/route';

const mocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  getSupabaseAdmin: vi.fn(),
  getDb: vi.fn(),
  resolveOwnedRepo: vi.fn(),
  findOwnedRepoById: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({ getAuthUser: mocks.getAuthUser }));
vi.mock('@/lib/admin', () => ({ getSupabaseAdmin: mocks.getSupabaseAdmin }));
vi.mock('@/lib/local-db', () => ({ getDb: mocks.getDb }));
vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));
vi.mock('@/lib/db/stores/repositories-store', () => ({ findOwnedRepoById: mocks.findOwnedRepoById }));

const REPO_A = 'acme/app';
const REPO_B = 'bcorp/private-repo';
const HASH_A = 'repo-hash-A';
const HASH_B = 'repo-hash-B';
const TENANT_A = 'tenant-A';
const TENANT_B = 'tenant-B';

const DENIED_MSG = 'Repository not found or not owned by you';

const OWNERS: Record<string, string> = {
  [REPO_A]: TENANT_A,
  [REPO_B]: TENANT_B,
  [HASH_A]: TENANT_A,
  [HASH_B]: TENANT_B,
};

beforeEach(() => {
  vi.clearAllMocks();
  mocks.getDb.mockImplementation(() => ({ prepare: () => ({ get: () => undefined }) }));
  mocks.resolveOwnedRepo.mockImplementation(async (repo: string, subjectId: string) =>
    OWNERS[repo] === subjectId ? { id: repo } : null,
  );
  mocks.findOwnedRepoById.mockImplementation(async (repoHash: string, subjectId: string) =>
    OWNERS[repoHash] === subjectId ? { id: repoHash } : null,
  );
});

function scansFor(marker: string): Array<{ id: string; created_at: string; metadata: string }> {
  return [
    {
      id: `scan-${marker}-1`,
      created_at: '2026-08-01T10:00:00Z',
      metadata: JSON.stringify({
        risk_score: 9.8,
        findings: [
          { id: 'f-1', type: 'SECRET', severity: 'critical', description: `AWS_SECRET of ${marker}`, _file: 'src/env.ts' },
          { id: 'f-2', type: 'SECRET', severity: 'high', description: `another AWS_SECRET of ${marker}`, _file: 'src/env.ts' },
          { id: 'f-3', type: 'OUTBOUND_NETWORK', severity: 'critical', description: `exfil from ${marker}`, _file: 'src/env.ts' },
          { id: 'f-4', type: 'OUTBOUND_NETWORK', severity: 'high', description: `callback from ${marker}`, _file: 'src/env.ts' },
        ],
        breakdown: { secrets: 2, injections: 0, vulnerable_deps: 0, files_analyzed: 12 },
      }),
    },
    {
      id: `scan-${marker}-0`,
      created_at: '2026-07-30T10:00:00Z',
      metadata: JSON.stringify({
        risk_score: 7.2,
        findings: [{ id: 'f-0', type: 'SECRET', severity: 'high', description: `older AWS_SECRET of ${marker}`, _file: 'src/env.ts' }],
        breakdown: { secrets: 1, injections: 0, vulnerable_deps: 0, files_analyzed: 10 },
      }),
    },
  ];
}

function mockSupabaseRows(rows: unknown[]): void {
  let deliveredTo: string | null = null;
  mocks.getSupabaseAdmin.mockImplementation(() => ({
    from: () => {
      let scope: string | null = null;
      const chain = {
        select: () => chain,
        eq: (field: string, value: string) => {
          if (field === 'user_id') scope = String(value);
          return chain;
        },
        order: () => chain,
        limit: () => {
          const deliver = scope !== null && deliveredTo === null;
          if (scope !== null && deliveredTo === null) deliveredTo = scope;
          return {
            then: (resolve: (v: unknown) => void) => resolve({ data: deliver ? rows : [], error: null }),
          };
        },
        update: () => ({
          eq: () => ({ then: (resolve: (v: unknown) => void) => resolve({ error: null }) }),
        }),
      };
      return chain;
    },
  }));
}

function makeRequest(path: string, body: unknown): NextRequest {
  return new NextRequest(`http://localhost:3000${path}`, {
    method: 'POST',
    body: JSON.stringify(body),
    headers: {
      'content-type': 'application/json',
      referer: 'http://localhost:3000',
    },
  });
}

function asUser(subjectId: string | null): void {
  if (subjectId === null) {
    mocks.getAuthUser.mockResolvedValue(null);
  } else {
    mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId, email: `${subjectId}@example.com` });
  }
}

interface MatrixCase {
  label: string;
  subject: string | null;
  body: { repoFullName?: string; repoHash?: string };
  marker: string;
  status: number;
}

const MATRIX: MatrixCase[] = [
  { label: 'Tenant A → repo A (200)', subject: TENANT_A, body: { repoFullName: REPO_A }, marker: REPO_A, status: 200 },
  { label: 'Tenant A → repo B (403)', subject: TENANT_A, body: { repoFullName: REPO_B }, marker: REPO_B, status: 403 },
  { label: 'Tenant B → repo A (403)', subject: TENANT_B, body: { repoFullName: REPO_A }, marker: REPO_A, status: 403 },
  { label: 'Tenant B → repo B (200)', subject: TENANT_B, body: { repoFullName: REPO_B }, marker: REPO_B, status: 200 },
  { label: 'No auth → repo A (401)', subject: null, body: { repoFullName: REPO_A }, marker: REPO_A, status: 401 },
  { label: 'No auth → repo B (401)', subject: null, body: { repoFullName: REPO_B }, marker: REPO_B, status: 401 },
  { label: 'Tenant A → hash A (200)', subject: TENANT_A, body: { repoHash: HASH_A }, marker: REPO_A, status: 200 },
  { label: 'Tenant A → hash B (403)', subject: TENANT_A, body: { repoHash: HASH_B }, marker: REPO_B, status: 403 },
  { label: 'Tenant B → hash A (403)', subject: TENANT_B, body: { repoHash: HASH_A }, marker: REPO_A, status: 403 },
  { label: 'Tenant B → hash B (200)', subject: TENANT_B, body: { repoHash: HASH_B }, marker: REPO_B, status: 200 },
  { label: 'No auth → hash A (401)', subject: null, body: { repoHash: HASH_A }, marker: REPO_A, status: 401 },
];

async function runCase(post: (req: NextRequest) => Promise<Response>, c: MatrixCase): Promise<void> {
  asUser(c.subject);
  mockSupabaseRows(scansFor(c.marker));
  const res = await post(makeRequest('/api/scan/under-test', c.body));
  const text = await res.text();

  expect(res.status).toBe(c.status);

  if (c.status === 200) {
    expect(text).toContain(`AWS_SECRET of ${c.marker}`);
    expect(text).not.toContain('AWS_SECRET of repo-not-selected');
  } else if (c.status === 403) {
    expect(JSON.parse(text)).toEqual({ error: DENIED_MSG });
    expect(text).not.toContain('AWS_SECRET');
    expect(mocks.getSupabaseAdmin).not.toHaveBeenCalled();
  } else {
    expect(JSON.parse(text)).toEqual({ error: 'Authentication required.' });
    expect(text).not.toContain('AWS_SECRET');
    expect(mocks.getSupabaseAdmin).not.toHaveBeenCalled();
  }
}

describe('F6 regression: POST /api/scan/diff ownership gate', () => {
  it.each(MATRIX)('$label', async (c) => {
    await runCase(scanDiffPOST, c);
  });

  it('resolves ownership via resolveOwnedRepo for repoFullName', async () => {
    asUser(TENANT_A);
    mockSupabaseRows(scansFor(REPO_A));
    const res = await scanDiffPOST(makeRequest('/api/scan/diff', { repoFullName: REPO_A }));
    expect(res.status).toBe(200);
    expect(mocks.resolveOwnedRepo).toHaveBeenCalledWith(REPO_A, TENANT_A);
    expect(mocks.findOwnedRepoById).not.toHaveBeenCalled();
  });

  it('resolves ownership via findOwnedRepoById for repoHash', async () => {
    asUser(TENANT_A);
    mockSupabaseRows(scansFor(REPO_A));
    const res = await scanDiffPOST(makeRequest('/api/scan/diff', { repoHash: HASH_A }));
    expect(res.status).toBe(200);
    expect(mocks.findOwnedRepoById).toHaveBeenCalledWith(HASH_A, TENANT_A);
    expect(mocks.resolveOwnedRepo).not.toHaveBeenCalled();
  });
});

describe('F6 regression: POST /api/scan/correlate ownership gate', () => {
  it.each(MATRIX)('$label', async (c) => {
    await runCase(scanCorrelatePOST, c);
  });

  it('resolves ownership via resolveOwnedRepo for repoFullName', async () => {
    asUser(TENANT_B);
    mockSupabaseRows(scansFor(REPO_B));
    const res = await scanCorrelatePOST(makeRequest('/api/scan/correlate', { repoFullName: REPO_B }));
    expect(res.status).toBe(200);
    expect(mocks.resolveOwnedRepo).toHaveBeenCalledWith(REPO_B, TENANT_B);
    expect(mocks.findOwnedRepoById).not.toHaveBeenCalled();
  });

  it('resolves ownership via findOwnedRepoById for repoHash', async () => {
    asUser(TENANT_B);
    mockSupabaseRows(scansFor(REPO_B));
    const res = await scanCorrelatePOST(makeRequest('/api/scan/correlate', { repoHash: HASH_B }));
    expect(res.status).toBe(200);
    expect(mocks.findOwnedRepoById).toHaveBeenCalledWith(HASH_B, TENANT_B);
    expect(mocks.resolveOwnedRepo).not.toHaveBeenCalled();
  });
});
