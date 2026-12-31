import { getDb, randomId } from '@/lib/local-db';
import { getAdmin, isSqlite, isSupabase, localIdToUuid, toSupabaseJson, fromSupabaseJson } from '@/lib/db';

export interface CachedScanRow {
  report_json: string;
  created_at: string;
}

function cacheUuid(repoFullName: string, commitHash: string, ownerId: string): string {
  return localIdToUuid(`scan_cache:${ownerId}:${repoFullName}#${commitHash}`);
}

export async function getCachedScan(
  repoFullName: string,
  commitHash: string,
  ownerId: string,
): Promise<CachedScanRow | null> {
  if (isSupabase('scan_cache')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('scan_cache')
        .select('report_json, created_at')
        .eq('repo_full_name', repoFullName)
        .eq('commit_hash', commitHash)
        .eq('owner_id', ownerId)
        .maybeSingle();
      if (data) {
        return {
          report_json: fromSupabaseJson(data.report_json as Record<string, unknown> | null),
          created_at: data.created_at as string,
        };
      }
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('scan_cache')) {
    try {
      const db = getDb();
      const row = db.prepare(
        'SELECT report_json, created_at FROM scan_cache WHERE repo_full_name = ? AND commit_hash = ? AND owner_id = ?',
      ).get(repoFullName, commitHash, ownerId) as CachedScanRow | undefined;
      if (row) return row;
    } catch {
      // ignore
    }
  }
  return null;
}

export async function putCachedScan(
  repoFullName: string,
  commitHash: string,
  prNumber: number | null,
  reportJson: string,
  ownerId: string,
): Promise<void> {
  if (isSqlite('scan_cache')) {
    try {
      const db = getDb();
      db.prepare(
        "INSERT OR REPLACE INTO scan_cache (id, repo_full_name, commit_hash, pr_number, owner_id, report_json, created_at) VALUES (?, ?, ?, ?, ?, ?, datetime('now'))",
      ).run(randomId(), repoFullName, commitHash, prNumber, ownerId, reportJson);
    } catch {
      // best-effort
    }
  }
  if (isSupabase('scan_cache')) {
    try {
      const supabase = getAdmin();
      await supabase.from('scan_cache').upsert(
        {
          id: cacheUuid(repoFullName, commitHash, ownerId),
          repo_full_name: repoFullName,
          commit_hash: commitHash,
          pr_number: prNumber,
          owner_id: ownerId,
          report_json: toSupabaseJson(reportJson),
        },
        { onConflict: 'repo_full_name,commit_hash,owner_id' },
      );
    } catch {
      // best-effort
    }
  }
}
