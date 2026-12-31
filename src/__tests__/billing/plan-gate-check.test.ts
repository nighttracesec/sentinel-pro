import { describe, it, expect, beforeEach, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  isAdmin: vi.fn(),
  getProfileTier: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({
  isAdmin: mocks.isAdmin,
  getSupabaseAdmin: vi.fn(),
}));

vi.mock('@/lib/db/stores/profile-store', () => ({
  getProfileTier: mocks.getProfileTier,
}));

vi.mock('@/lib/session', () => ({
  getPayPalSession: vi.fn(),
}));

vi.mock('@/utils/supabase/server', () => ({
  createClient: vi.fn(),
}));

import { checkPlanGate, checkCapability } from '@/lib/plan-gate';

describe('checkPlanGate hardening', () => {
  beforeEach(() => {
    mocks.isAdmin.mockReset().mockReturnValue(false);
    mocks.getProfileTier.mockReset();
  });

  it('denies users with no active subscription', async () => {
    mocks.getProfileTier.mockResolvedValue(null);
    const res = await checkPlanGate('user-1', 'PRO');
    expect(res.allowed).toBe(false);
    expect(res.reason).toContain('No active subscription');
  });

  it('allows admin bypass', async () => {
    mocks.isAdmin.mockReturnValue(true);
    const res = await checkPlanGate('user-1', 'PRO', 'admin@example.com');
    expect(res.allowed).toBe(true);
    expect(res.plan).toBe('ENTERPRISE');
  });

  it('allows ENTERPRISE against legacy PRO requirement (treated as any paid plan)', async () => {
    mocks.getProfileTier.mockResolvedValue('ENTERPRISE');
    const res = await checkPlanGate('user-1', 'PRO');
    expect(res.allowed).toBe(true);
  });

  it('allows ENTERPRISE via overridePlan', async () => {
    const res = await checkPlanGate('user-1', 'PRO', undefined, 'ENTERPRISE');
    expect(res.allowed).toBe(true);
  });

  it('denies FREE users (previously the -1/-1 indexOf hole granted access)', async () => {
    mocks.getProfileTier.mockResolvedValue('FREE');
    const res = await checkPlanGate('user-1', 'PRO');
    expect(res.allowed).toBe(false);
  });

  it('denies PRO tier at the gate when ENTERPRISE is required', async () => {
    mocks.getProfileTier.mockResolvedValue('PRO');
    const res = await checkPlanGate('user-1', 'ENTERPRISE');
    expect(res.allowed).toBe(false);
  });

  it('denies unrecognized override plans (indexOf -1 never grants)', async () => {
    const res = await checkPlanGate('user-1', 'PRO', undefined, 'UNKNOWN_PLAN');
    expect(res.allowed).toBe(false);
  });

  it('no longer bypasses for guest_ usernames', async () => {
    mocks.getProfileTier.mockResolvedValue(null);
    const res = await checkPlanGate('guest_abc123', 'PRO');
    expect(res.allowed).toBe(false);
  });
});

describe('checkCapability (capability-based gate)', () => {
  beforeEach(() => {
    mocks.isAdmin.mockReset().mockReturnValue(false);
    mocks.getProfileTier.mockReset();
  });

  it('denies users with no active subscription', async () => {
    mocks.getProfileTier.mockResolvedValue(null);
    const res = await checkCapability('user-1', 'prScanning');
    expect(res.allowed).toBe(false);
    expect(res.reason).toContain('No active subscription');
  });

  it('allows admin bypass', async () => {
    mocks.isAdmin.mockReturnValue(true);
    const res = await checkCapability('user-1', 'prScanning', 'admin@example.com');
    expect(res.allowed).toBe(true);
    expect(res.plan).toBe('ENTERPRISE');
  });

  it('allows ENTERPRISE for prScanning', async () => {
    mocks.getProfileTier.mockResolvedValue('ENTERPRISE');
    const res = await checkCapability('user-1', 'prScanning');
    expect(res.allowed).toBe(true);
  });

  it('allows ENTERPRISE via overridePlan', async () => {
    const res = await checkCapability('user-1', 'prScanning', undefined, 'ENTERPRISE');
    expect(res.allowed).toBe(true);
  });

  it('denies FREE for prScanning', async () => {
    mocks.getProfileTier.mockResolvedValue('FREE');
    const res = await checkCapability('user-1', 'prScanning');
    expect(res.allowed).toBe(false);
  });

  it('allows legacy PRO tier for prScanning (compat bridge)', async () => {
    mocks.getProfileTier.mockResolvedValue('PRO');
    const res = await checkCapability('user-1', 'prScanning');
    expect(res.allowed).toBe(true);
    expect(res.plan).toBe('PRO');
  });

  it('denies FREE for reportSigningCertified but allows ENTERPRISE', async () => {
    mocks.getProfileTier.mockResolvedValue('FREE');
    const free = await checkCapability('user-1', 'reportSigningCertified');
    expect(free.allowed).toBe(false);

    mocks.getProfileTier.mockResolvedValue('ENTERPRISE');
    const ent = await checkCapability('user-1', 'reportSigningCertified');
    expect(ent.allowed).toBe(true);
  });

  it('allows FREE for baselineScanning (FREE grants this capability)', async () => {
    mocks.getProfileTier.mockResolvedValue('FREE');
    const res = await checkCapability('user-1', 'baselineScanning');
    expect(res.allowed).toBe(true);
  });

  it('denies unrecognized override plans', async () => {
    const res = await checkCapability('user-1', 'prScanning', undefined, 'UNKNOWN_PLAN');
    expect(res.allowed).toBe(false);
  });
});
