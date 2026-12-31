import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type { NextRequest } from 'next/server';

const mocks = vi.hoisted(() => ({
  createClient: vi.fn(),
  createAuditLog: vi.fn(),
  sendAlert: vi.fn(),
  getDb: vi.fn(),
}));

vi.mock('@supabase/supabase-js', () => ({
  createClient: mocks.createClient,
}));

vi.mock('@/lib/audit', () => ({
  createAuditLog: mocks.createAuditLog,
}));

vi.mock('@/lib/notifier', () => ({
  sendAlert: mocks.sendAlert,
}));

vi.mock('@/lib/local-db', () => ({
  getDb: mocks.getDb,
}));

import { GET } from '@/app/api/cron/downgrades/route';

interface QueryOpts {
  failAllProfiles?: boolean;
  failOldScans?: boolean;
  failExpiredScans?: boolean;
  profiles?: { id: string; tier: string }[];
}

/**
 * Fake Supabase admin mirroring the query shapes the downgrades cron uses.
 * Query identity is derived from (table, selectCols, eq/not/lt call counts):
 *   - profiles select 'id, tier'                     -> allProfiles (retention)
 *   - profiles select 'id, tier, scheduled_tier,...' -> scheduledProfiles
 *   - scan_jobs select 'id' with eq()                -> expiredScans (per-user)
 *   - scan_jobs select 'id' without eq()             -> oldScans (30-day purge)
 */
function makeAdmin(opts: QueryOpts = {}) {
  const admin = {
    from: (table: string) => {
      const state: { selectCols?: string; eqCount: number; notCount: number; ltCount: number } = {
        eqCount: 0,
        notCount: 0,
        ltCount: 0,
      };
      const fail = (msg: string) => Promise.resolve({ data: null, error: { message: msg } });
      const chain = {
        select: (cols: string) => { state.selectCols = cols; return chain; },
        not: () => { state.notCount++; return chain; },
        lt: () => { state.ltCount++; return chain; },
        eq: () => { state.eqCount++; return chain; },
        is: () => chain,
        in: async () => ({ data: null, error: null }),
        insert: async () => ({ data: null, error: null }),
        update: () => ({
          eq: async () => ({ data: null, error: null }),
          in: async () => ({ data: null, error: null }),
        }),
        delete: () => {
          const delChain = {
            eq: () => delChain,
            in: () => delChain,
            lt: () => delChain,
            then: (resolve: (v: unknown) => unknown) => Promise.resolve({ data: null, error: null }).then(resolve),
          };
          return delChain;
        },
        then(resolve: (v: unknown) => unknown) {
          if (table === 'profiles' && state.selectCols === 'id, tier') {
            const p = opts.failAllProfiles ? fail('connection reset') : Promise.resolve({ data: opts.profiles ?? [], error: null });
            return p.then(resolve);
          }
          if (table === 'profiles') {
            return Promise.resolve({ data: [], error: null }).then(resolve);
          }
          if (table === 'scan_jobs' && state.eqCount > 0) {
            const p = opts.failExpiredScans ? fail('scan query failed') : Promise.resolve({ data: [], error: null });
            return p.then(resolve);
          }
          const p = opts.failOldScans ? fail('purge query failed') : Promise.resolve({ data: [], error: null });
          return p.then(resolve);
        },
      };
      return chain;
    },
    rpc: async (fn: string) => {
      if (fn === 'acquire_cron_lock') return { data: 'run-id', error: null };
      if (fn === 'recover_stuck_webhook_events') return { data: 0, error: null };
      return { data: null, error: null };
    },
  };
  return admin;
}

function makeRequest(auth?: string): NextRequest {
  return {
    headers: { get: (k: string) => (k === 'authorization' && auth ? auth : null) },
  } as unknown as NextRequest;
}

const ENV_BACKUP: Record<string, string | undefined> = {};

describe('cron downgrades route', () => {
  beforeEach(() => {
    for (const k of ['CRON_SECRET', 'NEXT_PUBLIC_SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY']) {
      ENV_BACKUP[k] = process.env[k];
    }
    process.env.CRON_SECRET = 'test-secret';
    process.env.NEXT_PUBLIC_SUPABASE_URL = 'http://supabase.test';
    process.env.SUPABASE_SERVICE_ROLE_KEY = 'svc-key';
    mocks.createClient.mockReset();
    mocks.createAuditLog.mockReset();
    mocks.sendAlert.mockReset();
    mocks.getDb.mockReset().mockReturnValue({
      prepare: () => ({ run: () => ({ changes: 1 }) }),
    } as never);
  });

  afterEach(() => {
    for (const [k, v] of Object.entries(ENV_BACKUP)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  describe('auth (P5 shared helper contract)', () => {
    it('rejects when CRON_SECRET is missing', async () => {
      delete process.env.CRON_SECRET;
      mocks.createClient.mockReturnValue(makeAdmin() as never);
      const res = await GET(makeRequest('Bearer test-secret'));
      expect(res.status).toBe(500);
    });

    it('rejects a wrong bearer token', async () => {
      mocks.createClient.mockReturnValue(makeAdmin() as never);
      const res = await GET(makeRequest('Bearer wrong-secret'));
      expect(res.status).toBe(401);
    });

    it('rejects a missing Authorization header', async () => {
      mocks.createClient.mockReturnValue(makeAdmin() as never);
      const res = await GET(makeRequest());
      expect(res.status).toBe(401);
    });

    it('accepts the correct bearer token', async () => {
      mocks.createClient.mockReturnValue(makeAdmin() as never);
      const res = await GET(makeRequest('Bearer test-secret'));
      expect(res.status).toBe(200);
    });
  });

  describe('R3 retention fail-closed', () => {
    it('reports success on a clean run', async () => {
      mocks.createClient.mockReturnValue(makeAdmin() as never);
      const res = await GET(makeRequest('Bearer test-secret'));
      const body = await res.json();
      expect(res.status).toBe(200);
      expect(body.success).toBe(true);
      expect(body.errors).toEqual([]);
    });

    it('aborts retention and reports failure when the allProfiles fetch fails', async () => {
      mocks.createClient.mockReturnValue(makeAdmin({ failAllProfiles: true }) as never);
      const res = await GET(makeRequest('Bearer test-secret'));
      const body = await res.json();

      expect(res.status).toBe(200);
      expect(body.success).toBe(false);
      expect(body.errors).toContain('Failed to fetch profiles for retention');
      expect(body.retentionPurged).toBe(0);
      expect(mocks.sendAlert).toHaveBeenCalledWith(expect.objectContaining({ title: 'Cron retention: fetch failed' }));
    });

    it('aborts the 30-day purge and reports failure when the oldScans fetch fails', async () => {
      mocks.createClient.mockReturnValue(makeAdmin({ failOldScans: true }) as never);
      const res = await GET(makeRequest('Bearer test-secret'));
      const body = await res.json();

      expect(res.status).toBe(200);
      expect(body.success).toBe(false);
      expect(body.errors).toContain('Failed to fetch old scan records for purge');
      expect(body.purged).toBe(0);
      expect(mocks.sendAlert).toHaveBeenCalledWith(expect.objectContaining({ title: 'Cron purge: fetch failed' }));
    });

    it('aborts the scan purge and reports failure when the expiredScans query fails', async () => {
      mocks.createClient.mockReturnValue(
        makeAdmin({ failExpiredScans: true, profiles: [{ id: 'user-1', tier: 'ENTERPRISE' }] }) as never,
      );
      const res = await GET(makeRequest('Bearer test-secret'));
      const body = await res.json();

      expect(res.status).toBe(200);
      expect(body.success).toBe(false);
      expect(body.errors).toContain('Retention scan query failed for user user-1...');
      expect(body.retentionPurged).toBe(0);
      expect(mocks.sendAlert).toHaveBeenCalledWith(expect.objectContaining({ title: 'Cron retention: scan query failed' }));
    });
  });
});
