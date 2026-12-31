import { NextRequest, NextResponse } from 'next/server';
import { getDb } from '@/lib/local-db';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';

export interface AIPatternSettings {
  enabled: boolean;
  autoScanOnLogin: boolean;
}

const DEFAULT_SETTINGS: AIPatternSettings = { enabled: false, autoScanOnLogin: false };

export async function GET() {
  const user = await getAuthUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });

  const db = getDb();
  const row = db.prepare('SELECT settings FROM user_settings WHERE user_id = ?').get(user.subjectId) as { settings: string } | undefined;

  if (!row) {
    return NextResponse.json(DEFAULT_SETTINGS);
  }

  const settings = { ...DEFAULT_SETTINGS, ...JSON.parse(row.settings) };
  return NextResponse.json(settings);
}

export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const user = await getAuthUser();
  if (!user) return NextResponse.json({ error: 'Authentication required.' }, { status: 401 });

  const body = await request.json();
  const settings: AIPatternSettings = { ...DEFAULT_SETTINGS, ...body };

  const db = getDb();
  db.prepare(`
    INSERT INTO user_settings (user_id, settings, updated_at)
    VALUES (?, ?, datetime('now'))
    ON CONFLICT(user_id) DO UPDATE SET
      settings = excluded.settings,
      updated_at = datetime('now')
  `).run(user.subjectId, JSON.stringify(settings));

  return NextResponse.json(settings);
}
