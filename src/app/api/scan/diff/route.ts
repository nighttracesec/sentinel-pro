import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { getDb } from '@/lib/local-db';
import { csrfGuard } from '@/lib/csrf';
import { computeSecurityDiff } from '@/lib/security-diff';
import { getSupabaseAdmin } from '@/lib/admin';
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

    const db = getDb();
    const supabase = getSupabaseAdmin();

    // Fetch current and previous scan — scoped to the caller's own jobs plus
    // GitHub-App jobs for the owned repo. Other tenants sharing this public repo
    // must never see or receive writes to each other's scan_jobs.
    const filterField = repoHash ? 'repo_hash' : 'repo_full_name';
    const filterValue = repoHash || repoFullName;

    const scans = await fetchOwnedRepoScans(supabase, filterField, filterValue, user.subjectId, 2);

    if (scans.length === 0) {
      return NextResponse.json({ diff: null, message: 'No previous scan data available.' });
    }

    if (scans.length === 1) {
      return NextResponse.json({
        diff: null,
        message: 'Only one scan exists. A second scan is needed for comparison.',
        scan_date: scans[0].created_at,
      });
    }

    const current = scans[0];
    const previous = scans[1];

    const currentMeta = typeof current.metadata === 'string' ? JSON.parse(current.metadata) : current.metadata;
    const prevMeta = typeof previous.metadata === 'string' ? JSON.parse(previous.metadata) : previous.metadata;

    const currentFindings: ForensicFinding[] = currentMeta.findings || currentMeta.topAlerts || [];
    const prevFindings: ForensicFinding[] = prevMeta.findings || prevMeta.topAlerts || [];

    const diff = computeSecurityDiff(
      {
        findings: currentFindings,
        topAlerts: currentMeta.topAlerts,
        breakdown: currentMeta.breakdown || { secrets: 0, injections: 0, vulnerable_deps: 0, files_analyzed: 0 },
        risk_score: currentMeta.risk_score || 0,
      },
      {
        findings: prevFindings,
        topAlerts: prevMeta.topAlerts,
        breakdown: prevMeta.breakdown || { secrets: 0, injections: 0, vulnerable_deps: 0, files_analyzed: 0 },
        risk_score: prevMeta.risk_score || 0,
        created_at: previous.created_at,
      },
    );

    // Store diff in current scan metadata for future reference
    const updatedMeta = { ...currentMeta, differential: { new_findings: diff.new_findings, resolved_findings: diff.resolved_findings, changed_findings: diff.changed_findings, prev_scan_date: previous.created_at } };
    await supabase
      .from('scan_jobs')
      .update({ metadata: updatedMeta })
      .eq('id', current.id);

    return NextResponse.json({ diff, current_scan: { id: current.id, date: current.created_at }, previous_scan: { id: previous.id, date: previous.created_at } });
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : 'Unknown error';
    console.error('[SCAN-DIFF] Error:', msg);
    return NextResponse.json({ error: 'Failed to compute security diff.' }, { status: 500 });
  }
}
