import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { getDb } from '@/lib/local-db';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });
  }

  const { repo } = await request.json();
  if (!repo) {
    return NextResponse.json({ error: 'Missing repo' }, { status: 400 });
  }

  const db = getDb();
  const isSupabaseMode = Boolean(process.env.NEXT_PUBLIC_SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY);
  const supabase = isSupabaseMode
    ? createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)
    : null;

  try {
    const repoRow = db.prepare(
      'SELECT id FROM repositories WHERE github_full_name = ? AND owner_id = ?',
    ).get(String(repo).toLowerCase(), user.subjectId) as { id: string } | undefined;
    if (!repoRow) {
      return NextResponse.json({ error: 'Repository not found or not owned by you' }, { status: 403 });
    }

    let versions;
    if (supabase) {
      // Webhook VERSION jobs are written to Supabase only (user_id 'github-app'),
      // so honouring the P0.5 RLS (owner-only reads) via the service role keyed
      // to this tenant-owned repo_hash keeps this endpoint both visible and safe.
      const { data, error } = await supabase
        .from('scan_jobs')
        .select('id, pr_number, pr_commit_sha, status, created_at, metadata')
        .eq('repo_hash', repoRow.id)
        .eq('scan_type', 'VERSION')
        .in('user_id', [user.subjectId, 'github-app'])
        .order('created_at', { ascending: false })
        .limit(50);
      if (error) return NextResponse.json({ error: `Supabase read failed: ${error.message}` }, { status: 500 });
      versions = data;
    } else {
      const rows = db.prepare(`
        SELECT id, pr_number, pr_commit_sha, status, created_at, metadata
        FROM scan_jobs
        WHERE repo_hash = ? AND user_id = ? AND scan_type = 'VERSION'
        ORDER BY created_at DESC
        LIMIT 50
      `).all(repoRow.id, user.subjectId) as {
        id: string; pr_number: number | null; pr_commit_sha: string | null;
        status: string; created_at: string; metadata: string;
      }[];
      versions = rows.map(r => ({
        id: r.id,
        pr_number: r.pr_number,
        pr_commit_sha: r.pr_commit_sha,
        status: r.status,
        created_at: r.created_at,
        metadata: (() => {
          try { return JSON.parse(r.metadata); } catch { return {}; }
        })(),
      }));
    }

    const normalized = (versions || []).map((v: { id: string; pr_number?: number | null; pr_commit_sha?: string | null; status: string; created_at: string; metadata: unknown }) => ({
      id: v.id,
      pr_number: v.pr_number ?? null,
      pr_commit_sha: v.pr_commit_sha ?? null,
      status: v.status,
      created_at: v.created_at,
      scan_type: 'VERSION',
      metadata: v.metadata || {},
    }));

    return NextResponse.json({ versions: normalized });
  } catch (error: unknown) {
    console.error('[VERSIONS] Query error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}