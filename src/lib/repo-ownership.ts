import { PRScannerService } from '@/core/engine/pr_scanner_service';
import { randomId } from '@/lib/local-db';
import { getSupabaseAdmin } from '@/lib/admin';
import { findOwnedRepo, upsertRepository } from '@/lib/db/stores/repositories-store';

export async function resolveOwnedRepo(
  repo: string,
  subjectId: string,
  providerToken?: string,
): Promise<{ id: string | number } | null> {
  // 1. Owned locally (owner_id holds the canonical subject id: UUID for SaaS
  //    users, PayPal external id for legacy users).
  //    ⚠️ CACHE ONLY — ADR-0011. SQLite never grants ownership by itself:
  //    if nothing matches here, steps 2–3 fall back to the GitHub token
  //    scopes and the Supabase repositories store (the authorities).
  //    Case-insensitive: the caller lowercases the repo, but stored names may
  //    preserve GitHub's original casing.
  const owned = await findOwnedRepo(repo, subjectId);
  if (owned) return owned;

  // 2. Not owned locally: only attribute the repo if the caller's GitHub token
  //    can read it. GitHub enforces token scopes, so a 403/404 here means no
  //    access — never attribute a repo the user cannot read.
  let verified: { id?: string | number; private?: boolean } | null = null;
  try {
    verified = await PRScannerService.fetchGitHub(`/repos/${repo}`, providerToken);
  } catch {
    verified = null;
  }
  if (verified && verified.id) {
    const newId = randomId();
    // P0.2 (commit 1): use the PERSISTED id, never the pre-generated one. If the
    // repo is already claimed by another tenant (or cannot be persisted), fail
    // closed instead of returning a phantom repo_hash.
    const persistedId = await upsertRepository({
      id: newId,
      github_id: verified.id,
      github_full_name: repo,
      owner_id: subjectId,
      visibility: verified.private ? 'PRIVATE' : 'PUBLIC',
    });
    if (persistedId === null) return null;
    return { id: persistedId };
  }

  // 3. Last resort: only attribute repos this user previously scanned via the
  //    Supabase store. Never attribute a repo owned by someone else.
  try {
    const supabase = getSupabaseAdmin();
    const { data: repoRow } = await supabase
      .from('repositories')
      .select('id, github_id')
      .ilike('github_full_name', repo)
      .eq('owner_id', subjectId)
      .maybeSingle();
    if (repoRow) {
      const persistedId = await upsertRepository({
        id: randomId(),
        github_id: repoRow.github_id,
        github_full_name: repo,
        owner_id: subjectId,
        visibility: 'PUBLIC',
      });
      if (persistedId === null) return null;
      return { id: persistedId };
    }
  } catch {
    // Fallback failed
  }

  return null;
}
