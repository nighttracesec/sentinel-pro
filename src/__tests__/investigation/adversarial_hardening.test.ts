/**
 * Investigation API — adversarial hardening (post-GPT gate review).
 *
 * Attack the gateway as AppSec, per the release-gate review:
 *
 *   H-01  Projections must never leak PII, even nested under allowed keys
 *         (github_id, paypal_subscription_id, ip_address, storage_url, tokens,
 *         production metadata, internal identity hashes).
 *   H-02  No pagination / filter / cursor / query-composition surface on ANY op:
 *         limit/offset/cursor/page/filter/where/select/orderBy/groupBy are
 *         rejected with 400 so a caller cannot dump O(N) rows or re-shape SQL.
 *   H-03  All five ops execute with ZERO database writes (read-only registry).
 *   H-04  security.list_incidents emits structured incident summaries from
 *         DependencyIntelligence rollups — never raw rollups (no internal
 *         hashes, no evidence blobs).
 *   H-05  Every audit entry carries a deterministic input_hash and the projected
 *         result_count, for successes AND denials (permitted/denied outcome).
 *   H-06  Write-shaped operation names are never dispatched to any handler.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  dispatchInvestigationOp,
  projectInvestigationResponse,
} from '@/lib/investigation/registry';
import { createSessionBudget } from '@/lib/investigation/session';

const mocks = vi.hoisted(() => ({
  isAdmin: vi.fn(),
  getSupabaseAdmin: vi.fn(),
  checkCapability: vi.fn(),
  getEffectivePlan: vi.fn(),
  createAuditLog: vi.fn(),
  resolveOwnedRepo: vi.fn(),
  computeDependencyIntelligence: vi.fn(),
  getObservationsByPackage: vi.fn(),
  getAllEvidenceObservations: vi.fn(),
  getCachedPackageReputation: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({ isAdmin: mocks.isAdmin, getSupabaseAdmin: mocks.getSupabaseAdmin }));
vi.mock('@/lib/plan-gate', () => ({ checkCapability: mocks.checkCapability, getEffectivePlan: mocks.getEffectivePlan }));
vi.mock('@/lib/audit', () => ({ createAuditLog: mocks.createAuditLog }));
vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));
vi.mock('@/lib/scanner/content_intel_dashboard', () => ({ computeDependencyIntelligence: mocks.computeDependencyIntelligence }));
vi.mock('@/lib/scanner/content_intel_evidence', () => ({
  getObservationsByPackage: mocks.getObservationsByPackage,
  getAllEvidenceObservations: mocks.getAllEvidenceObservations,
}));
vi.mock('@/lib/scanner/reputation_cache', () => ({ getCachedPackageReputation: mocks.getCachedPackageReputation }));

const principal = { type: 'LOCAL_INVESTIGATOR', owner: { subjectId: 'operator-1', email: 'operator@example.com' } } as const;

const session = () => createSessionBudget({ maxOperations: 50, maxResults: 2000, maxBytes: 2_000_000, maxSensitiveQueries: 10 });

/** Supabase client that supports the read chains used by admin.* and records every write. */
function recordingClient(writes: { op: string; table: string }[]) {
  const thenable = (value: unknown) => ({ then: (r: (v: unknown) => unknown) => r(value) });
  return {
    from: (table: string) => {
      const chain = {
        select: () => chain,
        eq: () => chain,
        gte: () => chain,
        lte: () => chain,
        ilike: () => chain,
        order: () => chain,
        limit: () => chain,
        single: () => thenable({ data: null, error: null }),
        maybeSingle: () => thenable({ data: null, error: null }),
        insert: () => { writes.push({ op: 'insert', table }); return thenable({ error: null }); },
        update: () => { writes.push({ op: 'update', table }); return thenable({ error: null }); },
        upsert: () => { writes.push({ op: 'upsert', table }); return thenable({ error: null }); },
        delete: () => { writes.push({ op: 'delete', table }); return thenable({ error: null }); },
        then: (r: (v: unknown) => unknown) => r({ data: [], count: 0, error: null }),
      };
      return chain;
    },
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.isAdmin.mockResolvedValue(true);
  mocks.checkCapability.mockResolvedValue(true);
  mocks.getEffectivePlan.mockResolvedValue({ tier: 'PRO' });
  mocks.createAuditLog.mockResolvedValue({ success: true, hash: 'h' });
  mocks.resolveOwnedRepo.mockResolvedValue({ id: 'repo-x' });
  mocks.getAllEvidenceObservations.mockReturnValue([]);
  mocks.computeDependencyIntelligence.mockReturnValue({ totalPackages: 0, corroboratedPackages: 0, packages: [] });
  mocks.getObservationsByPackage.mockReturnValue([]);
  mocks.getCachedPackageReputation.mockReturnValue({ package: 'x', reputation: 'trusted', score: 0.9, signals: [], lastUpdated: '2026-08-01T00:00:00Z' });
  mocks.getSupabaseAdmin.mockImplementation(() => recordingClient([]));
});

describe('H-01 — projections never leak PII, even nested under allowed keys', () => {
  it('strips deeply nested production PII inside admin.get_customer_metrics', () => {
    const leaked = {
      period: { start: '2026-08-01', end: '2026-08-12' },
      newCustomers: 3,
      activeCustomers: 2,
      churnedCustomers: 0,
      downgradedSubscriptions: 1,
      delinquent: 0,
      byPlan: {
        PRO: {
          count: 2,
          customers: [{
            email: 'billing@example.com',
            user_id: 'u_99',
            github_id: 'gh_42',
            paypal_subscription_id: 'sub_7X',
            ip_address: '10.0.0.9',
            access_token: 'sntl_supersecret',
            storage_url: 'https://s3.amazonaws.com/sentinel-private-bucket/k/ev',
            metadata: { token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.x' },
          }],
        },
      },
    };
    const projected = projectInvestigationResponse('admin.get_customer_metrics', leaked) as never;
    const s = JSON.stringify(projected);
    for (const needle of ['billing@example.com', 'u_99', 'gh_42', 'sub_7X', '10.0.0.9', 'sntl_supersecret', 's3.amazonaws.com', 'eyJhbGci']) {
      expect(s).not.toContain(needle);
    }
  });

  it('strips nested PII and internal identity hashes inside security.get_incident', () => {
    const leaked = {
      incidentId: 'sha256-x',
      contentHash: 'sha512-abc',
      riskBand: 'HIGH',
      firstSeen: '2026-08-01T00:00:00Z',
      lastSeen: '2026-08-12T00:00:00Z',
      signals: ['typosquat'],
      observations: [{
        description: 'hostile text',
        trust: 'DATA',
        evidence: {
          contentId: 'sha512-abc',
          packageIdentityHash: 'sha256-identity',
          packageHash: 'sha256-pkg',
          contributorHash: 'sha256-contrib',
          rawEvidence: [{ ip_address: '10.0.0.9', github_id: 'gh_1', token: 'ghp_1234567890abcdef' }],
        },
      }],
    };
    const projected = projectInvestigationResponse('security.get_incident', leaked) as never;
    const s = JSON.stringify(projected);
    for (const needle of ['sha256-identity', 'sha256-pkg', 'sha256-contrib', '10.0.0.9', 'gh_1', 'ghp_1234567890abcdef']) {
      expect(s).not.toContain(needle);
    }
    expect(s).toContain('hostile text');
  });
});

describe('H-02 — no pagination/filter/query-composition surface on any op', () => {
  const CONTROLS: ReadonlyArray<readonly [string, Record<string, unknown>]> = [
    ['admin.get_customer_metrics', {}],
    ['admin.get_customer_trends', { start: '2026-01-01', end: '2026-08-01' }],
    ['security.list_incidents', {}],
    ['security.get_incident', { incidentId: 'inc-1' }],
    ['security.reputation_lookup',       { package: 'lodash', version: '4.17.21' }],
  ];

  it('composition-shaped inputs are rejected with 400 on every op', async () => {
    for (const [op, good] of CONTROLS) {
      const control = await dispatchInvestigationOp(op, { ...good }, { principal, session: session() });
      expect(control.status).toBe(200);
      for (const poison of ['limit', 'offset', 'cursor', 'page', 'pageSize', 'paginate', 'filter', 'where', 'select', 'orderBy', 'groupBy', 'fields', 'fromTable']) {
        const r = await dispatchInvestigationOp(op, { ...good, [poison]: poison === 'paginate' ? true : 'x' }, { principal, session: session() });
        expect(r.status).toBe(400);
        expect((r.body as { error: string }).error).toBe('VALIDATION');
      }
    }
  });
});

describe('H-03 — the full registry executes with zero database writes', () => {
  it('successful dispatch across all five ops never calls insert/update/upsert/delete', async () => {
    const writes: { op: string; table: string }[] = [];
    mocks.getSupabaseAdmin.mockImplementation(() => recordingClient(writes));
    mocks.getAllEvidenceObservations.mockReturnValue([
      { id: 'obs-1', risk: 'high', identity: { packageIdentityHash: 'h', packageName: 'lodash', ecosystem: 'npm' } },
    ]);
    mocks.computeDependencyIntelligence.mockReturnValue({
      totalPackages: 1,
      corroboratedPackages: 1,
      packages: [{
        packageIdentity: 'npm:lodash@4.17.21',
        ecosystem: 'npm',
        evidenceCount: 2,
        distinctContributors: 2,
        firstSeenAt: 1750000000000,
        mostRecentAt: 1753000000000,
        maxRisk: 'high',
        corroborated: true,
      }],
    });

    const s = session();
    for (const [op, input] of [
      ['admin.get_customer_metrics', {}],
      ['admin.get_customer_trends', { start: '2026-01-01', end: '2026-08-01' }],
      ['security.list_incidents', {}],
      ['security.get_incident', { incidentId: 'inc-1' }],
      ['security.reputation_lookup',       { package: 'lodash', version: '4.17.21' }],
    ] as const) {
      const r = await dispatchInvestigationOp(op, input, { principal, session: s });
      expect(r.status).toBe(200);
    }
    expect(writes).toEqual([]);
  });
});

describe('H-04 — list_incidents emits structured summaries, never raw rollups', () => {
  it('maps DependencyIntelligence rollups to safe incident summaries (no hashes/blobs)', async () => {
    mocks.getAllEvidenceObservations.mockReturnValue([]);
    mocks.computeDependencyIntelligence.mockReturnValue({
      totalPackages: 1,
      corroboratedPackages: 1,
      packages: [{
        packageIdentity: 'npm:lodash@4.17.21',
        packageIdentityHash: 'sha256-identity-hash',
        ecosystem: 'npm',
        packageName: 'lodash',
        packageVersion: '4.17.21',
        packageHash: 'sha256-pkg-hash',
        evidenceCount: 4,
        distinctContributors: 2,
        distinctArtifacts: 3,
        firstSeenAt: 1750000000000,
        mostRecentAt: 1753000000000,
        maxRisk: 'critical',
        signals: [],
        corroborated: true,
        rawEvidence: [{ token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.x' }],
      }],
    });

    const r = await dispatchInvestigationOp('security.list_incidents', {}, { principal, session: session() });
    expect(r.status).toBe(200);
    const data = (r.body as { data: { incidents: unknown[] } }).data;
    const s = JSON.stringify(data);
    expect(s).toContain('npm:lodash@4.17.21');
    for (const needle of ['sha256-identity-hash', 'sha256-pkg-hash', 'packageVersion', 'distinctArtifacts', 'rawEvidence', 'eyJhbGci']) {
      expect(s).not.toContain(needle);
    }
    expect(data.incidents).toEqual([{
      dependency: 'npm:lodash@4.17.21',
      ecosystem: 'npm',
      packageName: 'lodash',
      version: '4.17.21',
      firstObserved: new Date(1750000000000).toISOString(),
      lastObserved: new Date(1753000000000).toISOString(),
      severity: 'critical',
      observations: 4,
      corroborations: 2,
      corroborated: true,
    }]);
  });
});

describe('H-05 — audit entries carry input_hash and result_count (permitted/denied)', () => {
  it('records a deterministic input_hash and the projected result_count on success', async () => {
    const a = await dispatchInvestigationOp('security.reputation_lookup',       { package: 'lodash', version: '4.17.21' }, { principal, session: session() });
    expect(a.status).toBe(200);
    const b = await dispatchInvestigationOp('security.reputation_lookup',       { package: 'lodash', version: '4.17.21' }, { principal, session: session() });
    expect(b.status).toBe(200);

    const entries = mocks.createAuditLog.mock.calls.map((c) => (c[1] as { metadata: Record<string, unknown> }).metadata);
    const [first, second] = entries;
    expect(first.inputHash).toMatch(/^[0-9a-f]{64}$/);
    expect(first.inputHash).toBe(second.inputHash);
    expect(first.outcome).toBe('permitted');
    expect(first.status).toBe(200);
    expect(first.resultCount).toBeTypeOf('number');
    expect(first.resultCount).toBeGreaterThan(0);
  });

  it('records input_hash + zero result_count + denied outcome on a 400 denial', async () => {
    const r = await dispatchInvestigationOp('security.not_a_real_op', { anything: 1 }, { principal, session: session() });
    expect(r.status).toBe(400);
    const metadata = (mocks.createAuditLog.mock.calls[0][1] as { metadata: Record<string, unknown> }).metadata;
    expect(metadata.inputHash).toMatch(/^[0-9a-f]{64}$/);
    expect(metadata.outcome).toBe('denied');
    expect(metadata.status).toBe(400);
    expect(metadata.resultCount).toBe(0);
  });

  it('records input_hash + denied outcome on a 429 budget denial', async () => {
    const exhausted = createSessionBudget({ maxOperations: 0, maxResults: 0, maxBytes: 0, maxSensitiveQueries: 0 });
    const r = await dispatchInvestigationOp('security.reputation_lookup',       { package: 'lodash', version: '4.17.21' }, { principal, session: exhausted });
    expect(r.status).toBe(429);
    const metadata = (mocks.createAuditLog.mock.calls[0][1] as { metadata: Record<string, unknown> }).metadata;
    expect(metadata.outcome).toBe('denied');
    expect(metadata.status).toBe(429);
    expect(metadata.inputHash).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('H-06 — write-shaped operation names are never dispatched', () => {
  it('rejects mutation op names for every handler', async () => {
    const writes: { op: string; table: string }[] = [];
    mocks.getSupabaseAdmin.mockImplementation(() => recordingClient(writes));
    for (const op of [
      'security.mark_incident',
      'security.update_incident',
      'security.delete_incident',
      'security.insert_observation',
      'security.upsert_alert',
      'admin.revoke_token',
      'admin.grant_capability',
      'admin.update_profile',
    ]) {
      const r = await dispatchInvestigationOp(op, {}, { principal, session: session() });
      expect([400, 404]).toContain(r.status);
    }
    expect(writes).toEqual([]);
  });
});
