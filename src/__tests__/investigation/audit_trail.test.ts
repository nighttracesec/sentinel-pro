/**
 * Investigation API — audit trail invariant (INV-09).
 *
 * Every gateway transaction — success AND denial — must be appended to the
 * tamper-evident audit chain through the existing createAuditLog facility
 * (action INVESTIGATION_QUERY, resource SYSTEM), so a misused gateway is
 * never invisible to an audit review.
 *
 * TDD: modules under @/lib/investigation do not exist yet; this file pins the
 * audit contract and fails (red) until the gateway is implemented.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import { POST } from '../../app/api/investigation/query/route';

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
  mocks.resolveInvestigationPrincipal.mockResolvedValue({ type: 'LOCAL_INVESTIGATOR', owner: { subjectId: 'operator-1', email: 'operator@example.com' } });
});

describe('INV-09 — every gateway transaction is audited', () => {
  it('records every successful operation with action INVESTIGATION_QUERY', async () => {
    for (const body of [
      { operation: 'security.list_incidents', input: {} },
      { operation: 'security.reputation_lookup', input: { package: 'lodash', version: '4.17.21' } },
      { operation: 'admin.get_customer_metrics', input: {} },
    ] as const) {
      const res = await POST(makeRequest(body));
      expect(res.status).toBe(200);
    }
    expect(mocks.createAuditLog).toHaveBeenCalledTimes(3);
    for (const call of mocks.createAuditLog.mock.calls) {
      const entry = call[1] as { action: string; resource_type: string };
      expect(entry.action).toBe('INVESTIGATION_QUERY');
      expect(entry.resource_type).toBe('SYSTEM');
    }
  });

  it('records denials too (validation and forbidden are not silent)', async () => {
    mocks.isAdmin.mockResolvedValue(false);
    const denied = await POST(makeRequest({ operation: 'admin.get_customer_metrics', input: {} }));
    expect(denied.status).toBe(403);
    const invalid = await POST(makeRequest({ operation: 'security.exploit_path', input: {} }));
    expect([400, 404]).toContain(invalid.status);
    expect(mocks.createAuditLog).toHaveBeenCalledTimes(2);
    for (const call of mocks.createAuditLog.mock.calls) {
      expect((call[1] as { action: string }).action).toBe('INVESTIGATION_QUERY');
    }
  });
});
