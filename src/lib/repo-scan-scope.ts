/**
 * Scan-history scoping — the ONLY way scan/diff, scan/correlate and scan/pr may
 * read scan_jobs history for a repo.
 *
 * A public repo can legitimately be attributed to MULTIPLE tenants (see
 * resolveOwnedRepo step 2: any caller whose GitHub token can read a public repo
 * becomes an owner). scan_jobs rows are therefore NOT interchangeable between
 * tenants even when they share a repo_hash/repo_full_name: a job belongs either
 * to the tenant that started it, or to the GitHub App that scanned it via a PR
 * webhook on a repo the caller owns.
 *
 * This helper scopes every read to `user_id = subjectId` OR `user_id =
 * 'github-app'`. The GitHub-App branch is safe because the caller already passed
 * the canonical ownership gate (findOwnedRepoById / resolveOwnedRepo), so the
 * app's PR evidence for that repo is legitimately readable by its owner. A naive
 * `.eq('user_id', subjectId)` alone would break the legitimate case where a repo
 * is scanned via the App and the owner then asks for diff/correlation.
 */
import type { SupabaseClient } from '@supabase/supabase-js';

export const GITHUB_APP_SCAN_OWNER = 'github-app';

export interface ScopedScanJob {
  id: string;
  created_at: string;
  metadata: unknown;
}

/**
 * Fetch the most recent COMPLETED scan_jobs for a repo that the caller is
 * allowed to see: the caller's own jobs plus GitHub-App jobs for the repo.
 * Merged and sorted newest-first, capped at `limit`.
 */
export async function fetchOwnedRepoScans(
  supabase: SupabaseClient,
  filterField: 'repo_hash' | 'repo_full_name',
  filterValue: string,
  subjectId: string,
  limit: number,
): Promise<ScopedScanJob[]> {
  const rows: ScopedScanJob[] = [];
  for (const scope of [subjectId, GITHUB_APP_SCAN_OWNER]) {
    const { data } = await supabase
      .from('scan_jobs')
      .select('id, created_at, metadata')
      .eq(filterField, filterValue)
      .eq('user_id', scope)
      .eq('status', 'COMPLETED')
      .order('created_at', { ascending: false })
      .limit(limit);
    if (data) rows.push(...(data as ScopedScanJob[]));
  }
  rows.sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  return rows.slice(0, limit);
}
