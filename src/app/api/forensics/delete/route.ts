/**
 * Sentinel: Local delete endpoint for scan_jobs (SQLite)
 */

import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { getDb } from '@/lib/local-db';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';
import { localIdToUuid } from '@/lib/db';

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  const supabase = createClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL!,
    process.env.SUPABASE_SERVICE_ROLE_KEY!
  );

  const { action, jobId, repoHash } = await request.json();
  const db = getDb();

  try {
    if (action === 'DELETE_ONE') {
      if (!jobId) return NextResponse.json({ error: 'Missing jobId' }, { status: 400 });
      const info = db.prepare('DELETE FROM scan_jobs WHERE id = ? AND user_id = ?').run(jobId, user.subjectId);
      if (info.changes === 0) return NextResponse.json({ error: 'Scan job not found or access denied' }, { status: 404 });
      // P0.3: mirror the owner filter to Supabase and use the same id mapping as
      // the dual-write path. A bare `.eq('id', jobId)` (raw local id, no owner)
      // could delete another tenant's row in dual mode.
      try { await supabase.from('scan_jobs').delete().eq('id', localIdToUuid(jobId)).eq('user_id', user.subjectId); } catch (_ignore) {}
      return NextResponse.json({ success: true, deleted: 1 });

    } else if (action === 'DELETE_ALL') {
      if (!repoHash) return NextResponse.json({ error: 'Missing repoHash' }, { status: 400 });
      const info = db.prepare('DELETE FROM scan_jobs WHERE repo_hash = ? AND user_id = ?').run(repoHash, user.subjectId);
      try { await supabase.from('scan_jobs').delete().eq('repo_hash', repoHash).eq('user_id', user.subjectId); } catch (_ignore) {}
      return NextResponse.json({ success: true, deleted: info.changes });
    }

    return NextResponse.json({ error: 'Invalid action' }, { status: 400 });
  } catch (error: unknown) {
    console.error('[FORENSICS] Delete error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
