import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';
import { updateScanJobFlags } from '@/lib/db/stores/scan-jobs-store';

export async function PATCH(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }
  const { id, is_pinned, user_note } = await request.json();

  try {
    if (!id) return NextResponse.json({ error: 'Missing id' }, { status: 400 });

    await updateScanJobFlags(id, user.subjectId, { is_pinned, user_note });

    return NextResponse.json({ success: true });
  } catch (error: unknown) {
    console.error('[SCAN-JOBS] PATCH error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
