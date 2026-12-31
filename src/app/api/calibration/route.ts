import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';
import { isAdmin } from '@/lib/admin';
import { computeCalibrationFromDb, ingestScanData } from '@/lib/db/stores/calibration-store';
import type { ScanRun, ScanFinding } from '@/lib/ground_truth/schema';

/**
 * Calibration API — the Cloud feedback loop.
 *
 * GET  /api/calibration  → current CalibrationSnapshot (precision per detector,
 *                          FP rate per language, severity usefulness, drift).
 * POST /api/calibration  → ingest scan_runs + scan_findings (from the harness
 *                          or any scanner), so human verdicts attach to findings.
 *                          WRITE-ONLY for admins: the corpus is global ground
 *                          truth — a regular tenant must never be able to seed
 *                          or poison the model (Decision Integrity).
 */

export async function GET() {
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }
  try {
    return NextResponse.json({ success: true, calibration: computeCalibrationFromDb() });
  } catch (error: unknown) {
    console.error('[CALIBRATION] Read error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  // Decision Integrity: the ground-truth corpus is shared global evidence. Only
  // an admin may seed it — otherwise any authenticated tenant could inject or
  // poison calibration globally.
  if (!isAdmin(user.email, user.subjectId)) {
    return NextResponse.json({ error: 'Admin access required.' }, { status: 403 });
  }

  try {
    const body = await request.json();
    const runs = (body.runs || []) as ScanRun[];
    const findings = (body.findings || []) as ScanFinding[];
    if (!Array.isArray(runs) || !Array.isArray(findings)) {
      return NextResponse.json({ error: 'Expected { runs: [], findings: [] }' }, { status: 400 });
    }
    const result = ingestScanData(runs, findings);
    return NextResponse.json({ success: true, ...result });
  } catch (error: unknown) {
    console.error('[CALIBRATION] Ingest error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
