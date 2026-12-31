import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';
import { deleteApiTokenOwnedBy } from '@/lib/auth/api-tokens';
import { createAuditLog } from '@/lib/audit';
import { getSupabaseAdmin } from '@/lib/admin';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * DELETE /api/access/tokens/:id — revoke one of the caller's own tokens.
 * Ownership-scoped: a user can only delete their own tokens, never admin's.
 */
export async function DELETE(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized.' }, { status: 401 });
  }

  const { id } = await params;
  if (!id || typeof id !== 'string' || id.length === 0) {
    return NextResponse.json({ error: 'Token id is required.' }, { status: 400 });
  }

  let deleted: boolean;
  try {
    deleted = await deleteApiTokenOwnedBy(id, user.subjectId);
  } catch {
    return NextResponse.json({ error: 'Token store unavailable.' }, { status: 503 });
  }
  if (!deleted) {
    return NextResponse.json({ error: 'Token not found.' }, { status: 404 });
  }

  const admin = getSupabaseAdmin();
  await createAuditLog(admin, {
    user_id: user.subjectId,
    action: 'API_TOKEN_REVOKED',
    resource_type: 'AUTH',
    resource_id: id,
    metadata: {},
  });

  return NextResponse.json({ success: true }, { status: 200 });
}