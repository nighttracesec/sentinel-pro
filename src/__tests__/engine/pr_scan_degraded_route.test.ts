/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
/**
 * A3 regression: POST /api/scan/pr must degrade (never green) when analysis is
 * incomplete — zero files analyzed, or an enabled detection engine failed.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';
import { POST } from '../../app/api/scan/pr/route';

vi.mock('@/lib/http/scan-quota', () => ({
  withScanQuota: async (_input: unknown, handle: () => Promise<Response>) => handle(),
}));

const mocks = vi.hoisted(() => ({
  getAuthUser: vi.fn(),
  getUserPlanFromSupabase: vi.fn(),
  checkCapability: vi.fn(),
  getLocalUserPlan: vi.fn(),
  getEffectivePlan: vi.fn(),
  getDb: vi.fn(),
  randomId: vi.fn(),
  csrfGuard: vi.fn(),
  checkApiQuota: vi.fn(),
  incrementApiCall: vi.fn(),
  getDailyScanCount: vi.fn(),
  getThrottlingStatusForUser: vi.fn(),
  incrementScanCount: vi.fn(),
  getSupabaseAdmin: vi.fn(),
  resolveOwnedRepo: vi.fn(),
  fetchOwnedRepoScans: vi.fn(),
  scanFilesForAIPatterns: vi.fn(),
  getAIPatternSummary: vi.fn(),
  runEnhancedDetection: vi.fn(),
  scanPR: vi.fn(),
  fetchGitHub: vi.fn(),
  resolveIntelligenceCallerSafe: vi.fn(),
  assertRemoteScanCapability: vi.fn(),
  resolveScanBillingContext: vi.fn(),
}));

vi.mock('@/lib/plan-gate', () => ({
  getAuthUser: mocks.getAuthUser,
  getUserPlanFromSupabase: mocks.getUserPlanFromSupabase,
  checkCapability: mocks.checkCapability,
  getLocalUserPlan: mocks.getLocalUserPlan,
  getEffectivePlan: mocks.getEffectivePlan,
}));

vi.mock('@/lib/local-db', () => ({
  getDb: mocks.getDb,
  randomId: mocks.randomId,
}));

vi.mock('@/lib/csrf', () => ({ csrfGuard: mocks.csrfGuard }));
vi.mock('@/lib/auth/intelligence-auth', () => ({
  resolveIntelligenceCallerSafe: mocks.resolveIntelligenceCallerSafe,
  assertRemoteScanCapability: mocks.assertRemoteScanCapability,
}));
vi.mock('@/lib/groups/billing-context', () => ({ resolveScanBillingContext: mocks.resolveScanBillingContext }));

vi.mock('@/lib/usage-meter', () => ({
    reserveApiQuota: async () => {
      const verdict = await mocks.checkApiQuota();
      return { ...verdict, commit: async () => {}, release: async () => {} };
    },
    incrementScanCount: mocks.incrementScanCount,
    getDailyScanCount: mocks.getDailyScanCount,
    getThrottlingStatusForUser: mocks.getThrottlingStatusForUser,
    incrementApiCall: mocks.incrementApiCall,
  }));

vi.mock('@/lib/admin', () => ({ getSupabaseAdmin: mocks.getSupabaseAdmin }));
vi.mock('@/lib/repo-ownership', () => ({ resolveOwnedRepo: mocks.resolveOwnedRepo }));
vi.mock('@/lib/repo-scan-scope', () => ({ fetchOwnedRepoScans: mocks.fetchOwnedRepoScans }));

vi.mock('@/lib/ai-pattern-detector', () => ({
  scanFilesForAIPatterns: mocks.scanFilesForAIPatterns,
  getAIPatternSummary: mocks.getAIPatternSummary,
}));

vi.mock('@/core/enhanced/runner', () => ({ runEnhancedDetection: mocks.runEnhancedDetection }));

vi.mock('@/core/engine/pr_scanner_service', () => ({
  PRScannerService: {
    scanPR: mocks.scanPR,
    fetchGitHub: mocks.fetchGitHub,
  },
}));

interface FakeDbState {
  userSettingsRow?: { settings: string } | undefined;
}

function makeDb(state: FakeDbState) {
  return {
    prepare: (sql: string) => ({
      all: () => {
        if (sql.includes('security_contracts')) return [];
        return [];
      },
      get: () => {
        if (sql.includes('user_settings')) return state.userSettingsRow;
        return undefined;
      },
      run: () => ({ changes: 1 }),
    }),
  };
}

const ENHANCED_OK = {
  totalFindings: 0,
  categories: [],
  scannedAt: new Date().toISOString(),
  totalCritical: 0,
  totalHigh: 0,
  totalMedium: 0,
  totalLow: 0,
};

function postRequest() {
  return new NextRequest('http://localhost/api/scan/pr', {
    method: 'POST',
    headers: { 'Idempotency-Key': 'scan-test-key-0001' },
    body: JSON.stringify({ repo: 'acme/app', prNumber: 7 }),
  });
}

beforeEach(() => {
  vi.resetAllMocks();
  mocks.getAuthUser.mockResolvedValue({ subjectId: 'user-1', email: 'dev@example.com', provider: 'LEGACY' });
  mocks.resolveIntelligenceCallerSafe.mockResolvedValue({ ok: true, caller: { subjectId: 'user-1', mode: 'token', scopes: ['scan'] } });
  mocks.assertRemoteScanCapability.mockResolvedValue({ ok: true });
  mocks.resolveScanBillingContext.mockResolvedValue({ ok: true, context: { billingOwnerId: 'user-1', plan: 'ENTERPRISE', groupId: null, repositoryId: null } });
  mocks.getUserPlanFromSupabase.mockResolvedValue('ENTERPRISE');
  mocks.checkCapability.mockResolvedValue({ allowed: true, plan: 'ENTERPRISE' });
  mocks.getLocalUserPlan.mockResolvedValue('ENTERPRISE');
  mocks.getEffectivePlan.mockResolvedValue('ENTERPRISE');
  mocks.checkApiQuota.mockResolvedValue({ allowed: true, used: 0, limit: 100000 });
  mocks.randomId.mockReturnValue('scan-1');
  mocks.csrfGuard.mockReturnValue(null);
  mocks.incrementApiCall.mockResolvedValue(undefined);
  mocks.getDailyScanCount.mockResolvedValue(0);
  mocks.getThrottlingStatusForUser.mockResolvedValue({ mode: 'NORMAL_PRIORITY', latencyMultiplier: 1, warning: null });
  mocks.incrementScanCount.mockResolvedValue(undefined);
  mocks.getSupabaseAdmin.mockReturnValue({});
  mocks.resolveOwnedRepo.mockResolvedValue({ id: 'repo-1', full_name: 'acme/app' });
  mocks.fetchOwnedRepoScans.mockResolvedValue([]);
  mocks.fetchGitHub.mockImplementation(async (endpoint: string) => {
    if (String(endpoint).includes('/files')) {
      return [{ filename: 'index.js', patch: '+const x = 1 + 2;\n', status: 'added' }];
    }
    return { head: { sha: 'sha-123' }, user: { login: 'alice' }, additions: 5 };
  });
});

describe('A3 regression: scan/pr route fails closed on incomplete analysis', () => {
  it('accepts a scoped Sentinel API token for a full PR scan without requiring browser CSRF', async () => {
    mocks.getAuthUser.mockResolvedValue(null);
    mocks.getDb.mockReturnValue(makeDb({}));
    mocks.scanPR.mockResolvedValue({
      level1: { status: 'PASS', filesAnalyzed: 1, score: 0 },
      level2: {},
      level3: { samples: [] },
    });
    mocks.scanFilesForAIPatterns.mockReturnValue({ findings: [], riskScore: 0 });
    mocks.runEnhancedDetection.mockReturnValue(ENHANCED_OK);
    const request = new NextRequest('http://localhost/api/scan/pr', {
      method: 'POST',
      headers: { Authorization: 'Bearer sentinel-test-key', 'Idempotency-Key': 'scan-test-key-0001' },
      body: JSON.stringify({ repo: 'acme/app', prNumber: 7, expectedHeadSha: 'sha-123' }),
    });

    const res = await POST(request);

    expect(res.status).toBe(200);
    expect(mocks.resolveIntelligenceCallerSafe).toHaveBeenCalledWith({ sessionUser: null, bearerToken: 'sentinel-test-key' });
    expect(mocks.assertRemoteScanCapability).toHaveBeenCalledWith('user-1', { subjectId: 'user-1', mode: 'token', scopes: ['scan'] });
    expect(mocks.csrfGuard).not.toHaveBeenCalled();
  });

  it('a fully completed clean scan is reported PASS with scan_degraded=false', async () => {
    mocks.getDb.mockReturnValue(makeDb({ userSettingsRow: undefined }));
    mocks.scanPR.mockResolvedValue({
      level1: { status: 'PASS', filesAnalyzed: 1, score: 0 },
      level2: {},
      level3: { samples: [] },
    });
    mocks.scanFilesForAIPatterns.mockReturnValue({ findings: [], riskScore: 0 });
    mocks.runEnhancedDetection.mockReturnValue(ENHANCED_OK);

    const res = await POST(postRequest());
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.level1.status).toBe('PASS');
    expect(body.scan_degraded).toBe(false);
  });

  it('zero files analyzed → DEGRADED, never PASS', async () => {
    mocks.getDb.mockReturnValue(makeDb({}));
    mocks.scanPR.mockResolvedValue({
      level1: { status: 'PASS', filesAnalyzed: 0, score: 0 },
      level2: {},
      level3: { samples: [] },
    });

    const res = await POST(postRequest());
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.scan_degraded).toBe(true);
    expect(body.level1.status).toBe('DEGRADED');
    expect(body.level1.status).not.toBe('PASS');
    expect(body.degraded_reasons).toContain('no_files_analyzed');
  });

  it('enabled detection engine failures → DEGRADED with reasons recorded', async () => {
    mocks.getDb.mockReturnValue(makeDb({ userSettingsRow: { settings: '{"enabled": true}' } }));
    mocks.scanPR.mockResolvedValue({
      level1: { status: 'PASS', filesAnalyzed: 1, score: 0 },
      level2: {},
      level3: { samples: [] },
    });
    mocks.scanFilesForAIPatterns.mockImplementation(() => { throw new Error('ai-pattern-engine-down'); });
    mocks.runEnhancedDetection.mockImplementation(() => { throw new Error('enhanced-engine-down'); });

    const res = await POST(postRequest());
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.scan_degraded).toBe(true);
    expect(body.level1.status).toBe('DEGRADED');
    expect(body.level1.status).not.toBe('PASS');
    expect(body.level1.confidence).toBe('Low');
    expect(body.degraded_reasons).toEqual(expect.arrayContaining([
      'ai_pattern_detection_failed',
      'enhanced_detection_failed',
    ]));
  });
});
