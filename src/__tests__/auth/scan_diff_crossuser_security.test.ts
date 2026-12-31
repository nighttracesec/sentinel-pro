/**
 * P0-A regression — cross-tenant evidence isolation on shared public repos.
 *
 * A public repo can be owned by MULTIPLE tenants (resolveOwnedRepo step 2: any
 * caller whose GitHub token can read a public repo becomes an owner). scan_jobs
 * are therefore per-tenant even when repo_hash/repo_full_name collide.
 *
 * Invariants (scan/diff AND scan/correlate):
 *   - B may only see B's own scan_jobs PLUS GitHub-App jobs for the owned repo.
 *   - B must NEVER receive A's evidence (confidentiality).
 *   - scan/diff's differential write must target B's OWN job, never A's (integrity).
 *   - every scan_jobs read must carry a user_id scope (subjectId | github-app).
 *
 * Regression of exploit-probe P0-A (formerly exploit_probe_p0a_scan_diff_crossuser).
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

const HASH_SHARED = 'shared-public-repo-hash';
const TENANT_A = 'tenant-A';
const TENANT_B = 'tenant-B';

interface ScanRow { id: string; created_at: string; metadata: string }

function scansFor(marker: string): ScanRow[] {
  return [
    {
      id: `scan-${marker}-1`,
      created_at: '2026-08-02T10:00:00Z',
      metadata: JSON.stringify({
        risk_score: 9.8,
        findings: [
          { id: 'f-1', type: 'SECRET', severity: 'critical', description: `AWS_SECRET of ${marker}`, _file: 'src/env.ts' },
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

interface ObservedCalls {
  selectEqs: Array<{ field: string; value: string }>;
  updateEqs: Array<{ field: string; value: string }>;
}

/**
 * Supabase mock that resolves scan_jobs per user_id scope — mirrors the two-scope
 * query in fetchOwnedRepoScans (subjectId then github-app), never returning rows
 * for scopes the route did not ask for.
 */
function mockSupabaseScoped(byScope: Record<string, ScanRow[]>): ObservedCalls {
  const selectEqs: Array<{ field: string; value: string }> = [];
  const updateEqs: Array<{ field: string; value: string }> = [];
  mocks.getSupabaseAdmin.mockImplementation(() => {
    let scope: string | null = null;
    const update = {
      eq: (field: string, value: string) => {
        updateEqs.push({ field, value });
        return update;
      },
      then: (resolve: (v: unknown) => void) => resolve({ error: null }),
    };
    const chain = {
      select: () => chain,
      eq: (field: string, value: string) => {
        if (field === 'user_id') {
          scope = String(value);
          selectEqs.push({ field, value: String(value) });
        } else {
          selectEqs.push({ field, value });
        }
        return chain;
      },
      order: () => chain,
      limit: () => ({
        then: (resolve: (v: unknown) => void) => resolve({ data: byScope[scope ?? ''] ?? [], error: null }),
      }),
      update: () => update,
    };
    return { from: () => chain };
  });
  return { selectEqs, updateEqs };
}

function makeRequest(path: string, body: unknown): NextRequest {
  return new NextRequest(`http://localhost:3000${path}`, {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'content-type': 'application/json', referer: 'http://localhost:3000' },
  });
}

function asUser(subjectId: string): void {
  mocks.getAuthUser.mockResolvedValue({ provider: 'SUPABASE', subjectId, email: `${subjectId}@example.com` });
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.getDb.mockImplementation(() => ({ prepare: () => ({ get: () => undefined }) }));
  mocks.findOwnedRepoById.mockResolvedValue({ id: HASH_SHARED });
  mocks.resolveOwnedRepo.mockResolvedValue({ id: HASH_SHARED });
});

describe('P0-A regression: cross-tenant evidence isolation on a shared repo', () => {
  it('scan/diff: B sees only B evidence and writes the differential into B own job', async () => {
    asUser(TENANT_B);
    // A owns the same public repo, but B's scoped query must never return A rows.
    const { selectEqs, updateEqs } = mockSupabaseScoped({
      [TENANT_B]: scansFor(TENANT_B),
      'github-app': [],
    });

    const res = await scanDiffPOST(makeRequest('/api/scan/diff', { repoHash: HASH_SHARED }));
    const text = await res.text();

    expect(res.status).toBe(200);
    expect(text).toContain('AWS_SECRET of tenant-B');
    expect(text).not.toContain('AWS_SECRET of tenant-A');

    expect(updateEqs).toContainEqual({ field: 'id', value: 'scan-tenant-B-1' });
    expect(updateEqs).not.toContainEqual({ field: 'id', value: 'scan-tenant-A-1' });

    expect(selectEqs).toContainEqual({ field: 'user_id', value: TENANT_B });
    expect(selectEqs).toContainEqual({ field: 'user_id', value: 'github-app' });
  });

  it('scan/diff: the repo owner still sees GitHub-App PR evidence (legit case preserved)', async () => {
    asUser(TENANT_B);
    const { selectEqs } = mockSupabaseScoped({
      [TENANT_B]: scansFor(TENANT_B),
      'github-app': scansFor('github-app'),
    });

    const res = await scanDiffPOST(makeRequest('/api/scan/diff', { repoHash: HASH_SHARED }));
    const text = await res.text();

    expect(res.status).toBe(200);
    expect(text).toContain('AWS_SECRET of github-app');
    expect(text).toContain('AWS_SECRET of tenant-B');
    expect(text).not.toContain('AWS_SECRET of tenant-A');
    expect(selectEqs).toContainEqual({ field: 'user_id', value: 'github-app' });
  });

  it('scan/correlate: B never receives A evidence on a shared repo', async () => {
    asUser(TENANT_B);
    const { selectEqs } = mockSupabaseScoped({
      [TENANT_B]: scansFor(TENANT_B),
      'github-app': [],
    });

    const res = await scanCorrelatePOST(makeRequest('/api/scan/correlate', { repoHash: HASH_SHARED }));
    const body = await res.json();

    expect(res.status).toBe(200);
    // correlate returns the current scan id / dates, not raw finding text — the
    // leak would surface as A's scan ids appearing in B's history.
    expect(body.current_scan.id).toBe('scan-tenant-B-1');
    expect(body.current_scan.id).not.toBe('scan-tenant-A-1');
    expect(body.historical_scans).toBe(1);
    expect(selectEqs).toContainEqual({ field: 'user_id', value: TENANT_B });
    expect(selectEqs).not.toContainEqual({ field: 'user_id', value: TENANT_A });
  });
});
