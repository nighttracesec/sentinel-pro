import { NextResponse } from 'next/server';
import { getDb } from '@/lib/local-db';
import { getSupabaseStatus } from '@/lib/health/supabase-status';

export async function GET() {
  const supabaseOk = await getSupabaseStatus();
  let sqliteOk = false;

  try {
    const db = getDb();
    db.prepare('SELECT 1').get();
    sqliteOk = true;
  } catch {
    sqliteOk = false;
  }

  const healthy = supabaseOk || sqliteOk;

  return NextResponse.json({
    status: healthy ? 'healthy' : 'degraded',
    supabase: supabaseOk ? 'up' : 'down',
    sqlite: sqliteOk ? 'up' : 'down',
    timestamp: new Date().toISOString(),
  }, { status: healthy ? 200 : 503 });
}
