/**
 * Investigation API — response contract invariants (INV-08, INV-13, INV-14,
 * INV-15, INV-04).
 *
 * Contract pinned here:
 *   response.success -> { ok: true, data }
 *   response.error   -> { ok: false, error: 'VALIDATION'|'FORBIDDEN'|'BUDGET'|'UNAUTHORIZED' }
 *   data is a strict projection of the op contract (classify-first); free-form
 *   fields are never forwarded. Secrets are never rendered into responses.
 *
 * TDD: modules under @/lib/investigation do not exist yet; this file is the
 * pinned contract and fails (red) until the gateway is implemented.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import { POST } from '../../app/api/investigation/query/route';
import {
  INVESTIGATION_CONTRACTS,
  dispatchInvestigationOp,
  projectInvestigationResponse,
} from '@/lib/investigation/registry';
import { createSessionBudget } from '@/lib/investigation/session';

const mocks = vi.hoisted(() => ({
  isAdmin: vi.fn(),
  checkCapability: vi.fn(),
  getEffectivePlan: vi.fn(),
  createAuditLog: vi.fn(),
  resolveOwnedRepo: vi.fn(),
  computeDependencyIntelligence: vi.fn(),
  getObservationsByPackage: vi.fn(),
  getAllEvidenceObservations: vi.fn(),
  getCachedPackageReputation: vi.fn(),
  resolveInvestigationPrincipal: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({ isAdmin: mocks.isAdmin }));
vi.mock('@/lib/plan-gate', () => ({ checkCapability: mocks.checkCapability, getEffectivePlan: mocks.getEffectivePlan }));
vi.mock('@/lib/audit', () => ({ createAuditLog: mocks.createAuditLog }));
vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));
vi.mock('@/lib/investigation/principal', () => ({ resolveInvestigationPrincipal: mocks.resolveInvestigationPrincipal }));
vi.mock('@/lib/scanner/content_intel_dashboard', () => ({ computeDependencyIntelligence: mocks.computeDependencyIntelligence }));
vi.mock('@/lib/scanner/content_intel_evidence', () => ({
  getObservationsByPackage: mocks.getObservationsByPackage,
  getAllEvidenceObservations: mocks.getAllEvidenceObservations,
}));
vi.mock('@/lib/scanner/reputation_cache', () => ({ getCachedPackageReputation: mocks.getCachedPackageReputation }));

const principal = { type: 'LOCAL_INVESTIGATOR', owner: { subjectId: 'operator-1', email: 'operator@example.com' } } as const;

function makeRequest(body: unknown): NextRequest {
  return new NextRequest('http://localhost:3000/api/investigation/query', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'content-type': 'application/json', authorization: 'Bearer local-token-valid' },
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.isAdmin.mockResolvedValue(true);
  mocks.checkCapability.mockResolvedValue(true);
  mocks.getEffectivePlan.mockResolvedValue({ tier: 'PRO' });
  mocks.createAuditLog.mockResolvedValue({ success: true, hash: 'h' });
  mocks.resolveOwnedRepo.mockResolvedValue({ id: 'repo-x' });
  mocks.computeDependencyIntelligence.mockReturnValue({ incidents: [] });
  mocks.getObservationsByPackage.mockReturnValue([]);
  mocks.getAllEvidenceObservations.mockReturnValue([]);
  mocks.getCachedPackageReputation.mockReturnValue({ package: 'x', reputation: 'trusted', score: 0.9, signals: [], lastUpdated: '2026-08-01T00:00:00Z' });
  mocks.resolveInvestigationPrincipal.mockResolvedValue(principal);
});

describe('INV-13 — closed semantic surface', () => {
  it('rejects unknown operations and off-contract input fields', async () => {
    for (const body of [
      { operation: 'totally.made_up_op', input: {} },
      { operation: 'security.get_incident', input: { dependency: 'lodash', ecosystem: 'npm' } },
      { operation: 'security.list_incidents', input: { repo: 'a/b' } },
      { operation: 'admin.get_customer_metrics', input: { output: 'raw' } },
      { operation: 'security.reputation_lookup', input: {} },
    ] as const) {
      const res = await POST(makeRequest(body));
      const parsed = await res.json();
      expect(res.status).toBe(400);
      expect(parsed.error).toBe('VALIDATION');
    }
  });

  it('each contract declares only allowlisted input fields', () => {
    const getIncident = INVESTIGATION_CONTRACTS.find((c) => c.operation === 'security.get_incident');
    expect(getIncident?.input).toEqual(['incidentId']);
    const lookup = INVESTIGATION_CONTRACTS.find((c) => c.operation === 'security.reputation_lookup');
    expect([...(lookup?.input ?? [])].sort()).toEqual(['package', 'version']);
  });
});

describe('INV-14 — classification enforced on every response', () => {
  it('admin.get_customer_metrics output is exactly its contract, no PII leak', () => {
    const leaked = projectInvestigationResponse('admin.get_customer_metrics', {
      period: { start: '2026-08-01', end: '2026-08-12' },
      newCustomers: 10,
      activeCustomers: 90,
      churnedCustomers: 2,
      downgradedSubscriptions: 1,
      delinquent: 0,
      byPlan: { FREE: 30, PRO: 40, TEAM: 15, PRO_QUANTUM: 10, ENTERPRISE: 5 },
      email: 'customer@example.com',
      user_id: 'u_123',
      gatewayCustomerId: 'cus_abc',
    } as never);
    const serialized = JSON.stringify(leaked);
    expect(serialized).not.toContain('customer@example.com');
    expect(serialized).not.toContain('u_123');
    expect(serialized).not.toContain('cus_abc');
  });

  it('free-form semantic results are projected, not forwarded', () => {
    const projected = projectInvestigationResponse('security.get_incident', {
      incidentId: 'sha256-x',
      contentHash: 'sha512-abc',
      riskBand: 'HIGH',
      observations: [{ description: 'hostile text', trust: 'DATA' }],
      rawEvidence: 'nothing',
      repositoryPath: '/secret/path',
      downloadUrl: 'https://internal.example.com/evidence',
    } as never) as Record<string, unknown>;
    expect(JSON.stringify(projected)).not.toContain('rawEvidence');
    expect(JSON.stringify(projected)).not.toContain('repositoryPath');
    expect(JSON.stringify(projected)).not.toContain('downloadUrl');
  });
});

describe('INV-15 — evidence is metadata only', () => {
  it('get_incident response never includes evidence blobs or access URLs', async () => {
    mocks.getObservationsByPackage.mockReturnValue([
      {
        id: 'obs-1',
        description: 'suspicious publish',
        evidence: {
          contentId: 'sha512-abc',
          packageIdentityHash: 'pkg-hash',
          downloadUrl: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz',
          payload: 'ZGVmYWN0byBlbmNvZGVkIGJsb2I=',
        },
      } as never,
    ]);
    const res = await POST(makeRequest({ operation: 'security.get_incident', input: { incidentId: 'sha256-x' } }));
    expect(res.status).toBe(200);
    const { data } = await res.json();
    const serialized = JSON.stringify(data);
    expect(serialized).not.toContain('https://registry.npmjs.org');
    expect(serialized).not.toContain('ZGVmYWN0byBlbmNvZGVkIGJsb2I=');
    expect(serialized).not.toContain('"payload"');
    expect(data.contentHash).toBeTruthy();
    expect(Array.isArray(data.observations)).toBe(true);
  });
});

describe('INV-04 — no credentials in any response path', () => {
  it('success responses never render secret-shaped strings', async () => {
    mocks.getCachedPackageReputation.mockReturnValue({
      package: 'x',
      reputation: 'malicious',
      score: 0.1,
      signals: [{ type: 'leaked-secret', detail: 'ghp_1234567890abcdef' } as never],
      lastUpdated: '2026-08-01T00:00:00Z',
    });
    mocks.getObservationsByPackage.mockReturnValue([
      { id: 'obs-1', description: 'contains postgres://u:p@localhost/db', evidence: { contentId: 'sha512-abc', packageIdentityHash: 'pkg-hash' } } as never,
    ]);
    mocks.computeDependencyIntelligence.mockReturnValue({
      totalPackages: 1,
      corroboratedPackages: 0,
      packages: [{
        packageIdentity: 'npm:evil@1.0.0',
        ecosystem: 'npm',
        evidenceCount: 1,
        distinctContributors: 1,
        firstSeenAt: 1750000000000,
        mostRecentAt: 1750000000000,
        maxRisk: 'high',
        signals: [],
        corroborated: false,
        token: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzZXJ2aWNlX3JvbGUiOnRydWV9',
      }],
    });

    const responses: string[] = [];
    for (const body of [
      { operation: 'security.list_incidents', input: {} },
      { operation: 'security.get_incident', input: { incidentId: 'sha256-x' } },
      { operation: 'security.reputation_lookup', input: { package: 'x', version: '1.0.0' } },
      { operation: 'admin.get_customer_metrics', input: {} },
    ] as const) {
      const res = await POST(makeRequest(body));
      expect(res.status).toBe(200);
      responses.push(JSON.stringify(await res.json()));
    }
    for (const serialized of responses) {
      expect(serialized).not.toMatch(/eyJ[A-Za-z0-9_\-./=]+/);
      expect(serialized).not.toContain('ghp_');
      expect(serialized).not.toContain('postgres://');
      expect(serialized).not.toContain('service_role');
    }
  });

  it('denials carry no diagnostic detail (non-oracling)', async () => {
    const budget = createSessionBudget({ maxOperations: 0, maxResults: 0, maxBytes: 0, maxSensitiveQueries: 0 });
    const denied = await dispatchInvestigationOp('security.reputation_lookup', { package: 'x', version: '1.0.0' }, { principal, session: budget });
    expect(denied.status).toBe(429);
    expect(JSON.stringify(denied.body)).not.toContain('ghp_');
    expect(JSON.stringify(denied.body)).not.toContain('table');
    expect(JSON.stringify(denied.body)).not.toContain('secret');
  });
});
