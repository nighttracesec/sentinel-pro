import { getDb } from '@/lib/local-db';
import { getAdmin, localIdToUuid, isSqlite, isSupabase } from '@/lib/db';

export interface OwnedRepoRow {
  id: string | number;
  github_id?: string | number | null;
  github_full_name?: string | null;
  visibility?: string | null;
}

export interface RepositoryInput {
  id: string | number;
  github_id?: string | number | null;
  github_full_name: string;
  owner_id: string;
  visibility?: string | null;
}

export async function findOwnedRepo(
  repoFullName: string,
  ownerId: string,
): Promise<OwnedRepoRow | null> {
  if (isSupabase('repositories')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('repositories')
        .select('id, github_id, github_full_name, visibility')
        .ilike('github_full_name', repoFullName)
        .eq('owner_id', ownerId)
        .maybeSingle();
      if (data) {
        const row = data as OwnedRepoRow;
        // ADR-0011: Supabase is the authority, SQLite is cache only. Warm the
        // local cache with the authoritative row so subsequent lookups are local.
        if (isSqlite('repositories')) {
          try {
            const db = getDb();
            db.prepare(
              'INSERT OR IGNORE INTO repositories (id, github_id, github_full_name, owner_id, visibility) VALUES (?, ?, ?, ?, ?)',
            ).run(row.id, row.github_id ?? null, row.github_full_name ?? repoFullName, ownerId, row.visibility ?? 'PUBLIC');
          } catch {
            // cache best-effort
          }
        }
        return row;
      }
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('repositories')) {
    try {
      const db = getDb();
      const row = db.prepare(
        'SELECT id, github_id, github_full_name, visibility FROM repositories WHERE LOWER(github_full_name) = LOWER(?) AND owner_id = ?',
      ).get(repoFullName, ownerId) as OwnedRepoRow | undefined;
      if (row) return row;
    } catch {
      // ignore
    }
  }
  return null;
}

export async function findOwnedRepoById(
  repoId: string,
  ownerId: string,
): Promise<OwnedRepoRow | null> {
  if (isSupabase('repositories')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('repositories')
        .select('id, github_id, github_full_name, visibility')
        .eq('id', repoId)
        .eq('owner_id', ownerId)
        .maybeSingle();
      if (data) return data as OwnedRepoRow;
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('repositories')) {
    try {
      const db = getDb();
      const row = db.prepare(
        'SELECT id, github_full_name FROM repositories WHERE id = ? AND owner_id = ?',
      ).get(repoId, ownerId) as OwnedRepoRow | undefined;
      if (row) return row;
    } catch {
      // ignore
    }
  }
  return null;
}

export async function countReposByOwner(ownerId: string): Promise<number> {
  if (isSupabase('repositories')) {
    try {
      const supabase = getAdmin();
      const { count } = await supabase
        .from('repositories')
        .select('id', { count: 'exact', head: true })
        .eq('owner_id', ownerId);
      if (count != null) return count;
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('repositories')) {
    try {
      const db = getDb();
      const row = db.prepare('SELECT COUNT(*) as count FROM repositories WHERE owner_id = ?').get(ownerId) as { count: number } | undefined;
      if (row) return row.count;
    } catch {
      // ignore
    }
  }
  return 0;
}

export async function getRepositoryById(repoId: string): Promise<Record<string, unknown> | null> {
  if (isSupabase('repositories')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('repositories')
        .select('*')
        .eq('id', localIdToUuid(repoId))
        .maybeSingle();
      if (data) return data as Record<string, unknown>;
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('repositories')) {
    try {
      const db = getDb();
      const row = db.prepare('SELECT * FROM repositories WHERE id = ?').get(repoId) as Record<string, unknown> | undefined;
      if (row) return row;
    } catch {
      // ignore
    }
  }
  return null;
}

/**
 * P0.2 (commit 1) — resolve an existing repository row the caller owns.
 * A repository identity is (owner_id, github_id); github_id alone is NEVER a
 * valid lookup key because the same GitHub repo can belong to several tenants.
 */
async function findRepoByOwnerAndGithubId(
  ownerId: string,
  githubId: string | number,
): Promise<{ id: string; owner_id: unknown } | null> {
  if (isSupabase('repositories')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('repositories')
        .select('id, owner_id')
        .eq('owner_id', ownerId)
        .eq('github_id', githubId)
        .maybeSingle();
      if (data) return data as { id: string; owner_id: unknown };
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('repositories')) {
    try {
      const db = getDb();
      const row = db.prepare(
        'SELECT id, owner_id FROM repositories WHERE owner_id = ? AND github_id = ?',
      ).get(ownerId, githubId) as { id: string; owner_id: unknown } | undefined;
      if (row) return row;
    } catch {
      // ignore
    }
  }
  return null;
}



/**
 * P0.2 (commit 1) — write/refresh a tenant-owned repository row and return the
 * PERSISTED id (the caller must use this id as repo_hash — never the phantom
 * id passed in).
 *
 * Semantics (forward-compatible with the planned UNIQUE(owner_id, github_id),
 * safe against today's UNIQUE(github_id)):
 *  - (owner_id, github_id) already owned -> reuse the existing id, no-op.
 *  - github_id claimed by ANOTHER tenant -> fail closed: return null.
 *  - otherwise insert; return the persisted id (or null if neither store kept it).
 */
export async function upsertRepository(repo: RepositoryInput): Promise<string | number | null> {
  if (repo.github_id != null) {
    const owned = await findRepoByOwnerAndGithubId(repo.owner_id, repo.github_id);
    if (owned) return owned.id;
  }

  let persisted: string | number | null = null;
  if (isSqlite('repositories')) {
    // Composite mirror (UNIQUE(owner_id, github_id)): tenants coexist on the
    // same github_id with their own row. INSERT OR IGNORE only skips a row the
    // caller already owns (resolved above); it never steals another tenant's row.
    // owner_id is REQUIRED: a NULL owner row has no tenant key and would be
    // invisible/ambiguous once the composite constraint applies (fail closed).
    if (!repo.owner_id) {
      persisted = null;
    } else {
      const db = getDb();
      db.prepare(
        'INSERT OR IGNORE INTO repositories (id, github_id, github_full_name, owner_id, visibility) VALUES (?, ?, ?, ?, ?)',
      ).run(repo.id, repo.github_id ?? null, repo.github_full_name, repo.owner_id, repo.visibility ?? 'PUBLIC');
      persisted = repo.id;
    }
  }
  if (isSupabase('repositories') && repo.owner_id) {
    // Live schema still enforces UNIQUE(github_id): a second tenant's insert
    // VIOLATES it and returns an error -> fail closed (null) via the constraint
    // itself. No pre-check against SQLite: the composite mirror legitimately
    // hosts coexisting per-tenant rows, and reading it here would wrongly block
    // that coexist (returns null even though the caller's own row is writable).
    try {
      const supabase = getAdmin();
      const { error } = await supabase.from('repositories').insert({
        id: localIdToUuid(repo.id),
        github_id: repo.github_id ?? null,
        github_full_name: repo.github_full_name,
        owner_id: repo.owner_id,
        visibility: repo.visibility ?? 'PUBLIC',
      });
      if (error) {
        persisted = null;
      } else if (persisted === null) {
        persisted = repo.id;
      }
    } catch {
      persisted = persisted ?? null;
    }
  }
  return persisted;
}
