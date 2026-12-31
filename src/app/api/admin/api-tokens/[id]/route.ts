import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { isAdmin } from '@/lib/admin';
import { csrfGuard } from '@/lib/csrf';
import { revokeApiToken } from '@/lib/auth/api-tokens';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * DELETE /api/admin/api-tokens/[id] — revoke a token. Idempotent: revoking a
 * missing token still answers 204.
 */
export async function DELETE(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user || !isAdmin(user.email ?? null, user.subjectId)) {
    return NextResponse.json({ error: 'Unauthorized.' }, { status: 401 });
  }

  const { id } = await params;
  await revokeApiToken(id);

  return new NextResponse(null, { status: 204 });
}
