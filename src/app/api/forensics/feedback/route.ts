import { NextRequest, NextResponse } from 'next/server';
import { getDb, randomId } from '@/lib/local-db';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';
import { isAdmin } from '@/lib/admin';
import { recordFeedback, getFindingRepo } from '@/lib/db/stores/calibration-store';
import { findOwnedRepo } from '@/lib/db/stores/repositories-store';

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  const { scan_job_id, repo_hash, rule_type, file_path, verdict, reason, comment, scan_finding_id } = await request.json();
  const db = getDb();

  if (!scan_job_id && !scan_finding_id) {
    return NextResponse.json({ error: 'Missing required fields: scan_job_id (or scan_finding_id)' }, { status: 400 });
  }

  // Ground-truth path: link feedback to a persisted scan finding (calibration loop)
  if (scan_finding_id) {
    // Decision Integrity: labeling ground-truth evidence feeds the GLOBAL
    // calibration corpus. Only the finding's repo owner (or an admin) may label
    // it — otherwise any tenant could relabel another tenant's evidence and move
    // global precision/FP metrics.
    if (!isAdmin(user.email, user.subjectId)) {
      const findingRepo = getFindingRepo(scan_finding_id);
      if (!findingRepo) {
        return NextResponse.json({ error: 'Scan finding not found' }, { status: 404 });
      }
      const owned = await findOwnedRepo(findingRepo, user.subjectId);
      if (!owned) {
        return NextResponse.json({ error: 'Scan finding not owned by you' }, { status: 403 });
      }
    }
    const result = recordFeedback({
      scanFindingId: scan_finding_id,
      verdict: verdict || 'UNKNOWN',
      reason: reason || '',
      reviewer: user.subjectId,
    });
    if (!result) {
      return NextResponse.json({ error: 'Scan finding not found' }, { status: 404 });
    }
    return NextResponse.json({ success: true, timeToDecideMs: result.timeToDecideMs });
  }

  try {
    // Verify feedback targets a scan owned by this user
    const job = db.prepare('SELECT id, user_id FROM scan_jobs WHERE id = ? AND user_id = ?').get(scan_job_id, user.subjectId) as { id: string; user_id: string } | undefined;
    if (!job) {
      return NextResponse.json({ error: 'Scan job not found or access denied' }, { status: 404 });
    }

    db.prepare(`
      INSERT INTO finding_feedback (id, scan_job_id, repo_hash, rule_type, file_path, verdict, reason, comment, owner_id, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(randomId(), scan_job_id, repo_hash, rule_type, file_path || 'unknown', verdict || 'UNKNOWN', reason || '', comment || '', job.user_id, new Date().toISOString());

    return NextResponse.json({ success: true });
  } catch (error: unknown) {
    console.error('[FEEDBACK] Insert error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
