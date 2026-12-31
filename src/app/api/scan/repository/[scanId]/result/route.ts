import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { resolveIntelligenceCallerSafe } from '@/lib/auth/intelligence-auth';
import { getRepositoryScanResult, isSafeScanId } from '@/lib/scanner/repository_scan_service';
import { authorizeRepositoryScanRead } from '@/lib/groups/service';
import { checkRepositoryScanStatusRateLimit } from '@/lib/scanner/repository-scan-rate-limit';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/** GET /api/scan/repository/[scanId]/result — result envelope, COMPLETED only. */
export async function GET(request: NextRequest, { params }: { params: Promise<{ scanId: string }> }) {
  const { scanId } = await params;
  if (!isSafeScanId(scanId)) {
    return NextResponse.json({ error: 'Scan not found.' }, { status: 404 });
  }

  const sessionUser = await getAuthUser();
  const authorization = request.headers.get('authorization') ?? '';
  const bearerToken = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).trim()
    : null;

  try {
    let ownerId: string | null = null;
    const groupKey = request.headers.get('x-sentinel-group-key');
    const memberKey = request.headers.get('x-sentinel-member-key');
    if (groupKey || memberKey) {
      ownerId = await authorizeRepositoryScanRead({ scanId, groupKey, memberKey, repositoryId: request.headers.get('x-sentinel-repository-id') });
    } else {
      const resolution = await resolveIntelligenceCallerSafe({ sessionUser: sessionUser ? { id: sessionUser.subjectId } : null, bearerToken });
      if (!resolution.ok) return NextResponse.json({ error: resolution.error }, { status: resolution.status });
      ownerId = await authorizeRepositoryScanRead({ scanId, actorId: resolution.caller.subjectId });
    }
    if (!ownerId) return NextResponse.json({ error: 'Scan not found.' }, { status: 404 });
    const rate = await checkRepositoryScanStatusRateLimit(`repository-result:${ownerId}:${scanId}`);
    if (!rate.allowed) return NextResponse.json({ error: 'Result rate limit exceeded.' }, { status: rate.degraded ? 503 : 429, headers: { 'Retry-After': String(rate.retryAfterSeconds) } });
    const outcome = await getRepositoryScanResult(scanId, ownerId);
    if (!outcome) {
      return NextResponse.json({ error: 'Scan not found.' }, { status: 404 });
    }
    if (!outcome.ok) {
      return NextResponse.json(
        { error: outcome.error, status: outcome.scanStatus },
        { status: outcome.status },
      );
    }
    return NextResponse.json({ scanId, status: 'COMPLETED', result: outcome.result });
  } catch {
    return NextResponse.json({ error: 'Failed to load scan result.' }, { status: 502 });
  }
}
