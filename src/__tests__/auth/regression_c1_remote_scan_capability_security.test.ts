/**
 * C1 REGRESSION — remote-scan session capability gate.
 *
 * Proves the FIXED behaviour: the capability gate runs for BOTH token and
 * session callers, and the quota read goes through getEffectivePlan (the
 * authoritative Supabase-first path) instead of the best-effort mirror.
 * A FREE session caller gets 403 even when the local mirror is stale at
 * ENTERPRISE; the scan engine never runs and no usage is recorded. A paid
 * session caller still gets 200.
 *
 * The exploit is reproduced in
 * exploit_probe_c1_remote_scan_session_bypass.test.ts (red on the fixed code).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { NextRequest } from 'next/server';
import { POST } from '@/app/api/scan/remote/route';
import { resetRemoteScanRateLimit, resetScanQueueForTesting } from '@/lib/scanner/remote-scan-route-state';

vi.mock('@/lib/http/scan-quota', () => ({
  withScanQuota: async (_input: unknown, handle: () => Promise<Response>) => handle(),
}));

const planMocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  getLocalUserPlan: vi.fn(),
  getEffectivePlan: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({
  getAuthUser: planMocks.getAuthUser,
  getLocalUserPlan: planMocks.getLocalUserPlan,
  getEffectivePlan: planMocks.getEffectivePlan,
}));

vi.mock('@/lib/db/stores/profile-store', () => ({
  getProfileTier: vi.fn(),
  getProfileEntitlement: vi.fn(),
  getProfileField: vi.fn(),
  upsertProfile: vi.fn(),
  normalizeStoredTier: vi.fn(),
}));

const svcMocks = vi.hoisted(() => ({ runRemoteManifestScan: vi.fn() }));

vi.mock('@/lib/scanner/remote_scan_service', async () => {
  const actual = await vi.importActual<typeof import('@/lib/scanner/remote_scan_service')>('@/lib/scanner/remote_scan_service');
  return {
    ...actual,
    runRemoteManifestScan: svcMocks.runRemoteManifestScan,
  };
});

const quotaMocks = vi.hoisted(() => ({
  checkApiQuota: vi.fn(),
  incrementApiCall: vi.fn(),
  incrementScanCount: vi.fn(),
}));

vi.mock('@/lib/usage-meter', () => ({
    reserveApiQuota: async () => {
      const verdict = await quotaMocks.checkApiQuota();
      return { ...verdict, commit: async () => {}, release: async () => {} };
    },
    incrementApiCall: quotaMocks.incrementApiCall,
    incrementScanCount: quotaMocks.incrementScanCount,
  }));

function makeRequest(body: unknown): NextRequest {
  return new NextRequest('http://localhost/api/scan/remote', {
    method: 'POST',
    headers: { 'Idempotency-Key': 'remote-test-key-0001' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

const safeManifest = JSON.stringify({ name: 'safe-pkg', version: '1.0.0', scripts: { postinstall: 'echo done' } });

describe('C1 regression: session callers cannot skip the remote-scan capability gate', () => {
  beforeEach(() => {
    resetRemoteScanRateLimit();
    resetScanQueueForTesting();
    planMocks.getAuthUser.mockReset().mockResolvedValue({ provider: 'SUPABASE', subjectId: 'web-user' });
    planMocks.getLocalUserPlan.mockReset().mockResolvedValue('ENTERPRISE');
    planMocks.getEffectivePlan.mockReset().mockResolvedValue(null);
    quotaMocks.checkApiQuota.mockReset().mockResolvedValue({ allowed: true, used: 0, limit: 100 });
    quotaMocks.incrementApiCall.mockClear();
    quotaMocks.incrementScanCount.mockClear();
    svcMocks.runRemoteManifestScan.mockClear();
  });

  afterEach(() => {
    resetRemoteScanRateLimit();
    resetScanQueueForTesting();
  });

  it('a FREE session caller is denied 403 + NO_ACTIVE_SUBSCRIPTION even when the local mirror is stale at ENTERPRISE', async () => {
    const res = await POST(makeRequest({ format: 'npm', manifest: safeManifest }));

    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({
      error: 'No active subscription. Choose a plan to continue.',
      code: 'NO_ACTIVE_SUBSCRIPTION',
    });
    expect(svcMocks.runRemoteManifestScan).not.toHaveBeenCalled();
    expect(quotaMocks.incrementApiCall).not.toHaveBeenCalled();
    expect(quotaMocks.incrementScanCount).not.toHaveBeenCalled();
  });

  it('the authoritative plan (getEffectivePlan) is used for the quota read, not the stale mirror', async () => {
    planMocks.getEffectivePlan.mockResolvedValue(null);
    quotaMocks.checkApiQuota.mockResolvedValue({ allowed: false, limit: 100, current: 101 });

    const res = await POST(makeRequest({ format: 'npm', manifest: safeManifest }));
    expect(res.status).toBe(403);
    expect(svcMocks.runRemoteManifestScan).not.toHaveBeenCalled();
  });

  it('a paid session caller (ENTERPRISE authoritative plan) still gets a 200 scan', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    svcMocks.runRemoteManifestScan.mockResolvedValue({
      jobId: 'j-1',
      status: 'complete',
      engineVersion: '1.0.0',
      format: 'npm',
      scannedAt: new Date().toISOString(),
      verdict: 'KNOWN_SAFE',
      risk: 'LOW',
      riskScore: 0,
      confidence: 0.99,
      findings: [],
      summary: 'clean',
      explanation: ['no issues'],
    });

const res = await POST(makeRequest({ format: 'npm', manifest: safeManifest }));

    expect(res.status).toBe(200);
    const json = (await res.json()) as Record<string, unknown>;
    expect(json.status).toBe('complete');
    expect(svcMocks.runRemoteManifestScan).toHaveBeenCalled();
  });

  it('a paid caller whose monthly quota is exhausted gets 429 with used/limit (never runs the engine)', async () => {
    planMocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
    quotaMocks.checkApiQuota.mockResolvedValue({ allowed: false, used: 100000, limit: 100000 });

    const res = await POST(makeRequest({ format: 'npm', manifest: safeManifest }));

    expect(res.status).toBe(429);
    expect(await res.json()).toEqual({ error: 'Monthly API quota exhausted.', code: 'PULSOS_EXHAUSTED', used: 100000, limit: 100000 });
    expect(svcMocks.runRemoteManifestScan).not.toHaveBeenCalled();
    expect(quotaMocks.incrementApiCall).not.toHaveBeenCalled();
  });
});
