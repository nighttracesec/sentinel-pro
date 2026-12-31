import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { getDb, randomId } from '@/lib/local-db';
import { csrfGuard } from '@/lib/csrf';
import type { SecurityContract, SecurityRuleId } from '@/types';
import { findOwnedRepo } from '@/lib/db/stores/repositories-store';

export async function GET(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  const repo = request.nextUrl.searchParams.get('repo');

  const db = getDb();
  let contracts: SecurityContract[];

  if (repo) {
    contracts = db.prepare(
      'SELECT * FROM security_contracts WHERE user_id = ? AND repo_full_name = ?',
    ).all(user.subjectId) as SecurityContract[];
  } else {
    contracts = db.prepare(
      'SELECT * FROM security_contracts WHERE user_id = ? ORDER BY repo_full_name NULLS FIRST',
    ).all(user.subjectId) as SecurityContract[];
  }

  const parsed = contracts.map(c => ({
    ...c,
    rules: JSON.parse(c.rules as unknown as string),
  }));

  return NextResponse.json({ contracts: parsed });
}

export async function PUT(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  try {
    const body = await request.json();
    const { rules } = body;
    let repo_full_name: string | undefined = body.repo_full_name;
    if (repo_full_name) repo_full_name = repo_full_name.toLowerCase();

    if (!rules || typeof rules !== 'object') {
      return NextResponse.json({ error: 'Missing or invalid rules object.' }, { status: 400 });
    }

    // Verify repo ownership if repo-scoped contract
    if (repo_full_name) {
      const owned = await findOwnedRepo(repo_full_name, user.subjectId);
      if (!owned) {
        return NextResponse.json({ error: 'Repository not found or not owned by you' }, { status: 403 });
      }
    }

    const validKeys: SecurityRuleId[] = [
      'no_eval', 'no_child_process', 'no_sockets', 'no_external_domains',
      'no_hardcoded_secrets', 'no_chmod', 'no_prototype_pollution', 'no_dynamic_require',
      'no_innerHTML', 'no_process_env_secrets', 'no_sql_injection', 'no_unsafe_imports',
      'no_pull_request_target', 'no_write_all_permissions', 'no_binary_files', 'no_large_files',
    ];

    const sanitizedRules: Record<string, boolean> = {};
    for (const key of validKeys) {
      sanitizedRules[key] = Boolean(rules[key]);
    }

    const db = getDb();
    const existing = db.prepare(
      'SELECT id FROM security_contracts WHERE user_id = ? AND repo_full_name IS ?',
    ).get(user.subjectId, repo_full_name || null) as { id: string } | undefined;

    const rulesJson = JSON.stringify(sanitizedRules);

    if (existing) {
      db.prepare(
        `UPDATE security_contracts SET rules = ?, updated_at = datetime('now') WHERE id = ?`,
      ).run(rulesJson, existing.id);
    } else {
      const id = randomId();
      db.prepare(
        `INSERT INTO security_contracts (id, user_id, repo_full_name, rules) VALUES (?, ?, ?, ?)`,
      ).run(id, user.subjectId, repo_full_name || null, rulesJson);
    }

    return NextResponse.json({ success: true, rules: sanitizedRules });
  } catch (e: unknown) {
    const message = e instanceof Error ? e.message : 'Unknown error';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}

export async function DELETE(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  const rawRepo = request.nextUrl.searchParams.get('repo');
  const repo = rawRepo ? rawRepo.toLowerCase() : null;

  const db = getDb();
  if (repo) {
    db.prepare('DELETE FROM security_contracts WHERE user_id = ? AND repo_full_name = ?').run(user.subjectId, repo);
  } else {
    db.prepare('DELETE FROM security_contracts WHERE user_id = ? AND repo_full_name IS NULL').run(user.subjectId);
  }

  return NextResponse.json({ success: true });
}
