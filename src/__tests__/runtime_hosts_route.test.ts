import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';

const mockGetUser = vi.fn();
const mockValidateApiToken = vi.fn();
const mockEnrollRuntimeHost = vi.fn();
const mockRevokeRuntimeHost = vi.fn();
const mockIsAdmin = vi.fn();
const mockRecordActivity = vi.fn();

let profilesFromImpl: (table: string) => unknown = () => makeChain({ data: { tier: 'PRO' }, error: null });
let hostsFromImpl: (table: string) => unknown = () => makeChain({ data: [], count: 0, error: null });

vi.mock('@/utils/supabase/server', () => ({
  createClient: async () => ({
    auth: { getUser: () => mockGetUser() },
    from: (table: string) => profilesFromImpl(table),
  }),
}));

vi.mock('@/lib/admin', () => ({
  getSupabaseAdmin: () => ({
    from: (table: string) => (table === 'profiles' ? profilesFromImpl(table) : hostsFromImpl(table)),
  }),
  isAdmin: (...args: unknown[]) => mockIsAdmin(...args),
}));

vi.mock('@/lib/auth/api-tokens', () => ({
  validateApiToken: (...args: unknown[]) => mockValidateApiToken(...args),
}));

vi.mock('@/lib/auth/runtime-tokens', () => ({
  enrollRuntimeHost: (...args: unknown[]) => mockEnrollRuntimeHost(...args),
  revokeRuntimeHost: (...args: unknown[]) => mockRevokeRuntimeHost(...args),
}));

vi.mock('@/lib/machine-activity', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/machine-activity')>();
  return {
    ...actual,
    recordMachineActivity: (...args: unknown[]) => mockRecordActivity(...args),
  };
});

import { GET, POST, DELETE } from '@/app/api/runtime/hosts/route';

function makeChain(result: Record<string, unknown>) {
  const chain: Record<string, unknown> = {};
  chain.select = () => chain;
  chain.eq = () => chain;
  chain.is = () => chain;
  chain.order = () => chain;
  chain.single = async () => result;
  chain.maybeSingle = async () => result;
  chain.then = (onF: (v: unknown) => unknown, onR?: (e: unknown) => unknown) =>
    Promise.resolve(result).then(onF, onR);
  return chain;
}

beforeEach(() => {
  vi.resetAllMocks();
  mockGetUser.mockResolvedValue({ data: { user: null }, error: null });
  mockIsAdmin.mockReturnValue(false);
  mockValidateApiToken.mockResolvedValue(null);
  mockRecordActivity.mockResolvedValue({ recorded: true, backend: 'supabase' });
  mockEnrollRuntimeHost.mockImplementation(async (input: { organizationId: string; deviceName: string; hostId: string }) => ({
    token: 'snt_rt_' + 'a'.repeat(43),
    host: {
      id: 'row-uuid-1',
      organization_id: input.organizationId,
      device_name: input.deviceName,
      host_id: input.hostId,
      token_hash: 'secret-hash-should-not-leak',
      status: 'HEALTHY',
      environment: 'production',
    },
  }));
  mockRevokeRuntimeHost.mockResolvedValue(true);
  profilesFromImpl = () => makeChain({ data: { tier: 'PRO' }, error: null });
  hostsFromImpl = () => makeChain({ data: [{ id: 'h1', token_hash: 'hash1' }], count: 0, error: null });
});

describe('/api/runtime/hosts (Bearer sntl_ + session cookie)', () => {
  it('enrolls with Bearer sntl_ (consumer scope), binds org to token subject and never leaks token_hash', async () => {
    mockValidateApiToken.mockResolvedValue({ id: 't1', subjectId: 'org-from-token', scopes: ['consumer'] });
    const res = await POST(
      new NextRequest('http://localhost/api/runtime/hosts', {
        method: 'POST',
        headers: { authorization: 'Bearer sntl_good', 'x-sentinel-machine-name': 'ignored-machine' },
        body: JSON.stringify({ deviceName: 'vps-prod-01', hostId: 'vps-prod-01-host', organizationId: 'evil-org' }),
      }),
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.ok).toBe(true);
    expect(body.token.startsWith('snt_rt_')).toBe(true);
    expect(body.host.token_hash).toBeUndefined();
    expect(body.host.organization_id).toBe('org-from-token');
    expect(mockEnrollRuntimeHost).toHaveBeenCalledWith(
      expect.objectContaining({ organizationId: 'org-from-token', deviceName: 'vps-prod-01', hostId: 'vps-prod-01-host' }),
    );
  });

  it('fails closed on invalid Bearer even when a cookie session exists', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'cookie-user' } }, error: null });
    mockValidateApiToken.mockResolvedValue(null);
    const res = await POST(
      new NextRequest('http://localhost/api/runtime/hosts', {
        method: 'POST',
        headers: { authorization: 'Bearer sntl_revoked' },
        body: JSON.stringify({ deviceName: 'vps-1' }),
      }),
    );
    expect(res.status).toBe(401);
    expect(mockEnrollRuntimeHost).not.toHaveBeenCalled();
  });

  it('rejects token with narrow non-runtime scope (403)', async () => {
    mockValidateApiToken.mockResolvedValue({ id: 't2', subjectId: 'org-x', scopes: ['scan'] });
    const res = await POST(
      new NextRequest('http://localhost/api/runtime/hosts', {
        method: 'POST',
        headers: { authorization: 'Bearer sntl_scan_only' },
        body: JSON.stringify({ deviceName: 'vps-1' }),
      }),
    );
    expect(res.status).toBe(403);
    expect(mockEnrollRuntimeHost).not.toHaveBeenCalled();
  });

  it('lists hosts scoped to caller organization and strips token_hash', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'session-user-1' } }, error: null });
    const res = await GET(new NextRequest('http://localhost/api/runtime/hosts'));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.runtime_max_hosts).toBe(3);
    expect(body.hosts[0].token_hash).toBeUndefined();
  });

  it('enforces host quota for non-admin callers', async () => {
    mockValidateApiToken.mockResolvedValue({ id: 't3', subjectId: 'org-quota', scopes: ['runtime'] });
    profilesFromImpl = () => makeChain({ data: { tier: 'PRO' }, error: null });
    hostsFromImpl = () => makeChain({ data: null, count: 3, error: null });
    const res = await POST(
      new NextRequest('http://localhost/api/runtime/hosts', {
        method: 'POST',
        headers: { authorization: 'Bearer sntl_rt_scope' },
        body: JSON.stringify({ deviceName: 'vps-4', hostId: 'new-host-4' }),
      }),
    );
    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.limit).toBe(3);
    expect(mockEnrollRuntimeHost).not.toHaveBeenCalled();
  });

  it('revokes only within caller organization (organizationId bound in DELETE)', async () => {
    mockValidateApiToken.mockResolvedValue({ id: 't4', subjectId: 'org-owner', scopes: ['consumer'] });
    const res = await DELETE(
      new NextRequest('http://localhost/api/runtime/hosts?id=host-row-9', {
        headers: { authorization: 'Bearer sntl_ok' },
      }),
    );
    expect(res.status).toBe(200);
    expect(mockRevokeRuntimeHost).toHaveBeenCalledWith('host-row-9', 'org-owner');
  });
});
