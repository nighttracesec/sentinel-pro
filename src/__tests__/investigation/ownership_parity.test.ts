/**
 * Investigation API — ownership/authority parity (INV-03, INV-06, INV-12).
 *
 * INV-03   capability != repo ownership: a capability does not grant repo
 *          access and vice versa.
 * INV-06   repo ownership cannot cross tenants: an operator for tenant A can
 *          never resolve a repo owned by tenant B.
 * INV-12   single authority: ownership is delegated to resolveOwnedRepo (the
 *          same authority the scan/API routes use) — the gateway never
 *          re-implements it, so the two can never drift.
 *
 * TDD: modules under @/lib/investigation do not exist yet; this file pins the
 * delegation contract and fails (red) until the gateway is implemented.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { resolveInvestigationOwnership, isScanScopedOperation } from '@/lib/investigation/scope';

const mocks = vi.hoisted(() => ({
  resolveOwnedRepo: vi.fn(),
}));

vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));

beforeEach(() => {
  vi.clearAllMocks();
});

describe('INV-03 — capability ≠ repo ownership', () => {
  it('scope resolution only checks ownership, never capability gates', async () => {
    mocks.resolveOwnedRepo.mockResolvedValue({ id: 'repo-x' });
    const result = await resolveInvestigationOwnership('operator-1', 'owner/repo');
    expect(result).toEqual({ id: 'repo-x' });
    expect(mocks.resolveOwnedRepo).toHaveBeenCalledTimes(1);
  });
});

describe('INV-06 — ownership cannot cross tenants', () => {
  it('a repo owned by tenant B never resolves for operator A', async () => {
    mocks.resolveOwnedRepo.mockResolvedValue(null);
    const result = await resolveInvestigationOwnership('tenant-A-operator', 'tenant-b/private-repo');
    expect(result).toBeNull();
  });
});

describe('INV-12 — single authority, zero drift', () => {
  it('gateway delegates to resolveOwnedRepo instead of duplicating it', async () => {
    await resolveInvestigationOwnership('operator-1', 'owner/repo');
    expect(mocks.resolveOwnedRepo).toHaveBeenCalledWith('owner/repo', expect.anything());
  });

  it('the 5 V0 ops are not scan-scoped (scan scoping is deferred)', () => {
    for (const op of [
      'admin.get_customer_metrics',
      'admin.get_customer_trends',
      'security.list_incidents',
      'security.get_incident',
      'security.reputation_lookup',
    ]) {
      expect(isScanScopedOperation(op)).toBe(false);
    }
  });
});
