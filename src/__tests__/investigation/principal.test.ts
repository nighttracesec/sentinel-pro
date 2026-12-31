/**
 * Investigation API — typed principal resolution (INV-18).
 *
 * resolveInvestigationPrincipal resolves a bearer token to a LOCAL_INVESTIGATOR
 * principal via the SAME api_tokens authority the CLI/Oracle use. Resolution is
 * read-only: it must never fabricate or update a profile/account.
 *
 * TDD: modules under @/lib/investigation do not exist yet; this file pins the
 * principal contract and fails (red) until it is implemented.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { resolveInvestigationPrincipal } from '@/lib/investigation/principal';
import { createApiToken, revokeApiToken } from '@/lib/auth/api-tokens';

const mocks = vi.hoisted(() => ({
  getSupabaseAdmin: vi.fn(),
}));

vi.mock('@/lib/admin', () => ({ getSupabaseAdmin: mocks.getSupabaseAdmin }));

beforeEach(() => {
  vi.clearAllMocks();
});

describe('INV-18 — typed principal, fail closed, no synthesized user', () => {
  it('fails closed on an unresolvable token', async () => {
    const result = await resolveInvestigationPrincipal('not-a-real-token');
    expect(result).toBeNull();
  });

  it('resolves a real local token to a typed LOCAL_INVESTIGATOR without any account write', async () => {
    const { token } = await createApiToken({ subjectId: 'operator-uuid', label: 'investigation-test' });
    const resolved = await resolveInvestigationPrincipal(token);
    expect(resolved?.type).toBe('LOCAL_INVESTIGATOR');
    expect(resolved?.owner.subjectId).toBe('operator-uuid');
    expect(mocks.getSupabaseAdmin).not.toHaveBeenCalled();
  });

  it('rejects an expired token', async () => {
    const { token } = await createApiToken({ subjectId: 'operator-uuid', label: 'investigation-test', expiresInDays: -1 });
    const resolved = await resolveInvestigationPrincipal(token);
    expect(resolved).toBeNull();
  });

  it('revokes a token immediately (kill switch)', async () => {
    const { token, id } = await createApiToken({ subjectId: 'operator-uuid', label: 'investigation-revoke' });
    expect(await resolveInvestigationPrincipal(token)).not.toBeNull();
    await revokeApiToken(id);
    expect(await resolveInvestigationPrincipal(token)).toBeNull();
  });
});
