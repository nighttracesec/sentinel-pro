import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { isContentIntelEnabled, normalizeIntegrity } from '@/lib/scanner/content_intel';
import { queryContentIntel } from '@/lib/scanner/content_intel_query';
import { resolveIntelligenceCallerSafe, assertLookupCapability } from '@/lib/auth/intelligence-auth';
import { recordLookupTelemetry } from '@/lib/scanner/content_intel_lookup_telemetry';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * Cloud Intelligence API — read-only query of the collective content knowledge.
 * Authenticated clients (CLI, Oracle) ask what the Cloud knows about a content
 * identity (canonical `sha512:<hex>` or raw SRI) without mutating any state.
 * A signed-in session wins over a bearer token; all callers are license-gated
 * (content_intel_lookup capability) regardless of mode. Lookup latency is
 * recorded as aggregated telemetry, best-effort.
 */
export async function POST(request: NextRequest) {
  const sessionUser = await getAuthUser();
  const authorization = request.headers.get('authorization') ?? '';
  const bearerToken = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).trim()
    : null;

  const resolution = await resolveIntelligenceCallerSafe({
    sessionUser: sessionUser ? { id: sessionUser.subjectId } : null,
    bearerToken,
  });
  if (!resolution.ok) {
    return NextResponse.json({ error: resolution.error }, { status: resolution.status });
  }
  const caller = resolution.caller;

  const gate = await assertLookupCapability(caller.subjectId, caller);
  if (!gate.ok) {
    return NextResponse.json({ error: gate.error, code: gate.code }, { status: gate.status });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body.' }, { status: 400 });
  }

  const record = (body ?? {}) as { contentId?: unknown; scannerVersion?: unknown; maxAgeMs?: unknown };
  const contentId = typeof record.contentId === 'string' ? record.contentId : '';

  if (!contentId) {
    return NextResponse.json({ error: 'Missing contentId.' }, { status: 400 });
  }
  if (!normalizeIntegrity(contentId)) {
    return NextResponse.json({ error: 'Malformed contentId.' }, { status: 400 });
  }
  if (!isContentIntelEnabled()) {
    return NextResponse.json({ error: 'Content-intel is disabled on this server.' }, { status: 503 });
  }

  const opts = {
    scannerVersion: typeof record.scannerVersion === 'string' ? record.scannerVersion : undefined,
    maxAgeMs:
      typeof record.maxAgeMs === 'number' && Number.isFinite(record.maxAgeMs) && record.maxAgeMs > 0
        ? record.maxAgeMs
        : undefined,
  };

  const startedAt = performance.now();
  const result = queryContentIntel(contentId, opts);
  recordLookupTelemetry({
    found: result.found,
    usable: result.usable,
    reason: result.reason,
    latencyMs: performance.now() - startedAt,
  });

  return NextResponse.json(result);
}
