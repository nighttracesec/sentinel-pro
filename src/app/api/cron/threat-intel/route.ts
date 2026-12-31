import { NextRequest, NextResponse } from 'next/server';
import { timingSafeBearerCompare } from '@/lib/cron-auth';
import { refreshThreatIntel } from '@/lib/threat-intel-sync';

export async function GET(request: NextRequest) {
  const expectedToken = process.env.CRON_SECRET;
  if (!expectedToken) {
    console.error('[CRON-INTEL] CRON_SECRET not configured');
    return NextResponse.json({ error: 'Server configuration error' }, { status: 500 });
  }
  const authHeader = request.headers.get('authorization');
  if (!timingSafeBearerCompare(authHeader, expectedToken)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  try {
    const result = await refreshThreatIntel();
    return NextResponse.json({ success: true, ...result });
  } catch (error) {
    console.error('[CRON-INTEL] Refresh error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
