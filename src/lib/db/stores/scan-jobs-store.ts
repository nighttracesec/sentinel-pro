import { getDb } from '@/lib/local-db';
import { getAdmin, isSqlite, isSupabase, localIdToUuid, fromSupabaseJson } from '@/lib/db';
import { GITHUB_APP_SCAN_OWNER } from '@/lib/repo-scan-scope';
import { findOwnedRepoById } from '@/lib/db/stores/repositories-store';

export interface ScanJobRow {
  id: string;
  user_id?: string;
  repo_full_name?: string;
  repo_hash?: string;
  pr_number?: number | null;
  status?: string;
  scan_type?: string;
  metadata: string;
  created_at: string;
}

export interface ScanJobFlagsPatch {
  is_pinned?: unknown;
  user_note?: unknown;
}

function normalizeSupabaseJob(row: Record<string, unknown>): ScanJobRow {
  const meta = row.metadata;
  return {
    id: String(row.id),
    user_id: row.user_id == null ? undefined : String(row.user_id),
    repo_full_name: row.repo_full_name == null ? undefined : String(row.repo_full_name),
    repo_hash: row.repo_hash == null ? undefined : String(row.repo_hash),
    pr_number: (row.pr_number as number | null | undefined) ?? null,
    status: row.status == null ? undefined : String(row.status),
    scan_type: row.scan_type == null ? undefined : String(row.scan_type),
    metadata: fromSupabaseJson(meta as Record<string, unknown> | string | null),
    created_at: String(row.created_at),
  };
}

export async function updateScanJobFlags(
  id: string,
  userId: string,
  patch: ScanJobFlagsPatch,
): Promise<void> {
  if (isSqlite('scan_jobs')) {
    try {
      const db = getDb();
      if (patch.is_pinned !== undefined) {
        db.prepare('UPDATE scan_jobs SET is_pinned = ? WHERE id = ? AND user_id = ?')
          .run(patch.is_pinned ? 1 : 0, id, userId);
      }
      if (patch.user_note !== undefined) {
        db.prepare('UPDATE scan_jobs SET user_note = ? WHERE id = ? AND user_id = ?')
          .run(patch.user_note, id, userId);
      }
    } catch {
      // SQLite disabled or unavailable
    }
  }
  if (isSupabase('scan_jobs')) {
    try {
      const update: Record<string, unknown> = {};
      if (patch.is_pinned !== undefined) update.is_pinned = Boolean(patch.is_pinned);
      if (patch.user_note !== undefined) update.user_note = patch.user_note;
      if (Object.keys(update).length > 0) {
        const supabase = getAdmin();
        await supabase
          .from('scan_jobs')
          .update(update)
          .eq('id', localIdToUuid(id))
          .eq('user_id', userId);
      }
    } catch {
      // best-effort
    }
  }
}

/**
 * P0.2 — repo_hash is NEVER sufficient authorization by itself. A public repo
 * can legitimately map to more than one tenant, so every read of scan history
 * MUST be scoped to the caller's tenant. `ownerId` is mandatory and is the
 * canonical subject id that owns the rows (scan_jobs.user_id).
 *
 * `includeGithubApp` opts GitHub-App rows (user_id = 'github-app') back in ONLY
 * when this repo_hash belongs to the caller (repositories.id == repo_hash AND
 * owner_id == ownerId). A public GitHub repo maps to per-tenant repo hashes; the
 * App's evidence rows are attached to the owning tenant's hash and must never
 * leak to a second tenant that merely opts in.
 */
export async function listScanJobsByRepoHash(
  repoHash: string,
  limit: number,
  ownerId: string,
  options?: { includeGithubApp?: boolean },
): Promise<ScanJobRow[]> {
  if (!ownerId) return [];
  const ownerScopes = [ownerId];
  if (options?.includeGithubApp) {
    const owned = await findOwnedRepoById(repoHash, ownerId);
    if (owned) ownerScopes.push(GITHUB_APP_SCAN_OWNER);
  }
  if (isSupabase('scan_jobs')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('scan_jobs')
        .select('id, user_id, repo_full_name, repo_hash, pr_number, status, metadata, created_at')
        .eq('repo_hash', repoHash)
        .in('user_id', ownerScopes)
        .is('deleted_at', null)
        .order('created_at', { ascending: false })
        .limit(limit);
      if (data && data.length > 0) {
        return (data as Record<string, unknown>[]).map(normalizeSupabaseJob);
      }
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('scan_jobs')) {
    try {
      const db = getDb();
      const placeholders = ownerScopes.map(() => '?').join(', ');
      return db.prepare(
        `SELECT id, user_id, repo_full_name, repo_hash, pr_number, status, metadata, created_at
         FROM scan_jobs
         WHERE repo_hash = ? AND deleted_at IS NULL AND user_id IN (${placeholders})
         ORDER BY created_at DESC
         LIMIT ?`,
      ).all(repoHash, ...ownerScopes, limit) as ScanJobRow[];
    } catch {
      // ignore
    }
  }
  return [];
}
