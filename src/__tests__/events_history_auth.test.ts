import { describe, it, expect, vi, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';

const mockValidateApiToken = vi.fn();
const mockGetUser = vi.fn();
const mockQueryResult = vi.fn();

vi.mock('@/lib/auth/api-tokens', () => ({
  validateApiToken: (...args: unknown[]) => mockValidateApiToken(...args),
}));

vi.mock('@/utils/supabase/server', () => ({
  createClient: async () => ({
    auth: {
      getUser: () => mockGetUser(),
    },
    from: () => {
      const chain: Record<string, unknown> = {};
      const self = () => chain;
      chain.select = self;
      chain.eq = (col: string, val: string) => {
        chain.__lastEq = [col, val];
        return chain;
      };
      chain.order = self;
      chain.gte = self;
      chain.lte = self;
      chain.or = self;
      chain.limit = async () => mockQueryResult();
      return chain;
    },
  }),
}));

import { GET } from '@/app/api/events/history/route';

function req(url: string, headers: Record<string, string> = {}) {
  return new NextRequest(url, { headers });
}

describe('GET /api/events/history authorization matrix', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockQueryResult.mockResolvedValue({ data: [], error: null });
  });

  it('Cookie Alice + no Bearer -> returns Alice events (200)', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'alice' } }, error: null });
    const res = await GET(req('http://localhost/api/events/history'));
    expect(res.status).toBe(200);
    expect(mockValidateApiToken).not.toHaveBeenCalled();
  });

  it('No Cookie + Bob Bearer with events:read -> returns 200', async () => {
    mockValidateApiToken.mockResolvedValue({
      id: 'tok-bob',
      subjectId: 'bob',
      scopes: ['events:read'],
      expiresAt: Date.now() + 60_000,
    });
    const res = await GET(
      req('http://localhost/api/events/history', { authorization: 'Bearer sntl_bob' })
    );
    expect(res.status).toBe(200);
    expect(mockGetUser).not.toHaveBeenCalled();
  });

  it('Cookie Alice + valid Bob Bearer (events:read) -> uses Bob, never Alice', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'alice' } }, error: null });
    mockValidateApiToken.mockResolvedValue({
      id: 'tok-bob',
      subjectId: 'bob',
      scopes: ['events:read'],
      expiresAt: Date.now() + 60_000,
    });
    const res = await GET(
      req('http://localhost/api/events/history?user_id=alice', { authorization: 'Bearer sntl_bob' })
    );
    expect(res.status).toBe(200);
    expect(mockGetUser).not.toHaveBeenCalled();
  });

  it('Cookie Alice + invalid/expired/revoked Bearer -> 401 fail-closed (no cookie fallback)', async () => {
    mockGetUser.mockResolvedValue({ data: { user: { id: 'alice' } }, error: null });
    mockValidateApiToken.mockResolvedValue(null);
    const res = await GET(
      req('http://localhost/api/events/history', { authorization: 'Bearer sntl_bad' })
    );
    expect(res.status).toBe(401);
    expect(mockGetUser).not.toHaveBeenCalled();
  });

  it.each(['consumer', 'scan', 'lookup', 'contribute', 'oracle'])(
    'Bearer with only %s scope -> 403 Forbidden (no implicit read)',
    async (scope) => {
      mockValidateApiToken.mockResolvedValue({
        id: 'tok-x',
        subjectId: 'bob',
        scopes: [scope],
        expiresAt: Date.now() + 60_000,
      });
      const res = await GET(
        req('http://localhost/api/events/history', { authorization: 'Bearer sntl_scoped' })
      );
      expect(res.status).toBe(403);
    }
  );

  it('No Cookie + no Bearer -> 401 Unauthorized', async () => {
    mockGetUser.mockResolvedValue({ data: { user: null }, error: null });
    const res = await GET(req('http://localhost/api/events/history'));
    expect(res.status).toBe(401);
  });
});
