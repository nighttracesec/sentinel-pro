/**
 * Investigation API — entitlement gate invariant (INV-11).
 *
 * The gateway must NOT duplicate the billing/plan gate. It calls the SAME
 * checkCapability/getEffectivePlan the API routes use, and denies with the
 * identical 403 non-oracling shape. A free/expired plan can never reach an
 * investigation handler.
 *
 * TDD: modules under @/lib/investigation do not exist yet; this file pins the
 * entitlement contract and fails (red) until the gateway is implemented.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import { POST } from '../../app/api/investigation/query/route';
import { dispatchInvestigationOp } from '@/lib/investigation/registry';
import { createSessionBudget } from '@/lib/investigation/session';

const mocks = vi.hoisted(() => ({
  isAdmin: vi.fn(),
  checkCapability: vi.fn(),
  getEffectivePlan: vi.fn(),
  createAuditLog: vi.fn(),
  resolveOwnedRepo: vi.fn(),
  computeDependencyIntelligence: vi.fn(),
  getObservationsByPackage: vi.fn(),
  getCachedPackageReputation: vi.fn(),
  resolveInvestigationPrincipal: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({ isAdmin: mocks.isAdmin }));
vi.mock('@/lib/plan-gate', () => ({ checkCapability: mocks.checkCapability, getEffectivePlan: mocks.getEffectivePlan }));
vi.mock('@/lib/audit', () => ({ createAuditLog: mocks.createAuditLog }));
vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));
vi.mock('@/lib/investigation/principal', () => ({ resolveInvestigationPrincipal: mocks.resolveInvestigationPrincipal }));
vi.mock('@/lib/scanner/content_intel_dashboard', () => ({ computeDependencyIntelligence: mocks.computeDependencyIntelligence }));
vi.mock('@/lib/scanner/content_intel_evidence', () => ({ getObservationsByPackage: mocks.getObservationsByPackage }));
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
  mocks.getCachedPackageReputation.mockReturnValue({ package: 'x', reputation: 'trusted', score: 0.9, signals: [], lastUpdated: '2026-08-01T00:00:00Z' });
  mocks.resolveInvestigationPrincipal.mockResolvedValue(principal);
});

describe('INV-11 — entitlement gate is identical to the API routes', () => {
  it('free plan -> same 403 non-oracling denial as the API routes', async () => {
    mocks.checkCapability.mockResolvedValue(false);
    const route = await POST(makeRequest({ operation: 'security.list_incidents', input: {} }));
    const body = await route.json();
    expect(route.status).toBe(403);
    expect(body.error).toBe('FORBIDDEN');
    expect(body).not.toHaveProperty('reason');
    expect(mocks.getObservationsByPackage).not.toHaveBeenCalled();
  });

  it('expired plan -> denied even with capability present', async () => {
    mocks.checkCapability.mockResolvedValue(true);
    mocks.getEffectivePlan.mockResolvedValue({ tier: 'FREE' });
    const res = await dispatchInvestigationOp('security.reputation_lookup', { package: 'x', version: '1.0.0' }, {
      principal,
      session: createSessionBudget({ maxOperations: 50, maxResults: 500, maxBytes: 1_000_000, maxSensitiveQueries: 10 }),
    });
    expect(res.status).toBe(403);
    expect((res.body as { error: string }).error).toBe('FORBIDDEN');
  });

  it('uses the shared gate, never a bespoke duplicate', async () => {
    await POST(makeRequest({ operation: 'security.list_incidents', input: {} }));
    expect(mocks.checkCapability).toHaveBeenCalled();
    expect(mocks.getEffectivePlan).toHaveBeenCalled();
  });
});
