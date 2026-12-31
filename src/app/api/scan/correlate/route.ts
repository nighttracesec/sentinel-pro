import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';
import { getSupabaseAdmin } from '@/lib/admin';
import { correlateFindings } from '@/lib/correlated-findings';
import { getDb } from '@/lib/local-db';
import { resolveOwnedRepo } from '@/lib/repo-ownership';
import { findOwnedRepoById } from '@/lib/db/stores/repositories-store';
import { fetchOwnedRepoScans } from '@/lib/repo-scan-scope';
import type { ForensicFinding } from '@/types';

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });

  try {
    const body = await request.json();
    const { repoHash, repoFullName } = body;

    if (!repoHash && !repoFullName) {
      return NextResponse.json({ error: 'Missing repoHash or repoFullName.' }, { status: 400 });
    }

    // Ownership gate: only the repo owner may read its scan history. This is the
    // canonical Sentinel authority (GitHub access + repositories store), not
    // scan_jobs.user_id. Response is identical for unknown and not-owned repos.
    const owned = repoHash
      ? await findOwnedRepoById(repoHash, user.subjectId)
      : await resolveOwnedRepo(repoFullName, user.subjectId);
    if (!owned) {
      return NextResponse.json({ error: 'Repository not found or not owned by you' }, { status: 403 });
    }

    const supabase = getSupabaseAdmin();

    const filterField = repoHash ? 'repo_hash' : 'repo_full_name';
    const filterValue = repoHash || repoFullName;

    const scans = await fetchOwnedRepoScans(supabase, filterField, filterValue, user.subjectId, 10);

    if (scans.length === 0) {
      return NextResponse.json({ correlation: null, message: 'No scan data available for correlation.' });
    }

    const currentScan = scans[0];
    const currentMeta = typeof currentScan.metadata === 'string'
      ? JSON.parse(currentScan.metadata)
      : currentScan.metadata;

    const currentFindings: ForensicFinding[] = currentMeta.findings || currentMeta.topAlerts || [];

    const historicalScans = scans.slice(1).map(s => {
      const meta = typeof s.metadata === 'string' ? JSON.parse(s.metadata) : s.metadata;
      return {
        id: s.id,
        created_at: s.created_at,
        findings: (meta.findings || meta.topAlerts || []) as ForensicFinding[],
      };
    });

    const correlation = correlateFindings(currentFindings, historicalScans);

    const db = getDb();
    const existing = db.prepare('SELECT settings FROM user_settings WHERE user_id = ?').get(user.subjectId) as { settings: string } | undefined;
    const settings = existing ? JSON.parse(existing.settings) : {};

    const correlationEnabled = settings?.correlation_enabled !== false;

    return NextResponse.json({
      correlation: correlationEnabled ? correlation : null,
      current_scan: { id: currentScan.id, date: currentScan.created_at },
      historical_scans: scans.length - 1,
      enabled: correlationEnabled,
    });
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : 'Unknown error';
    console.error('[CORRELATE] Error:', msg);
    return NextResponse.json({ error: 'Failed to compute finding correlations.' }, { status: 500 });
  }
}
