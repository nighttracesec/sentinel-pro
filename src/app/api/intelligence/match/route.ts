import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { isContentIntelEnabled, normalizeIntegrity } from '@/lib/scanner/content_intel';
import { resolveIntelligenceCallerSafe, assertLookupCapability } from '@/lib/auth/intelligence-auth';
import { validateIdentity, validateSignals } from '@/lib/scanner/content_intel_contribution';
import { computeMatch } from '@/lib/scanner/content_intel_match';
import { recordMatchTelemetry } from '@/lib/scanner/content_intel_lookup_telemetry';
import { checkMatchRateLimit } from '@/lib/scanner/content-intel-match-rate-limit';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * Cloud Intelligence API — read-only intelligence match (N3.3).
 *
 * A scanner (CLI, Oracle) submits what it is currently analyzing: the content
 * identity it derived, an optional package identity (ecosystem/package@version)
 * and the signals it observed. The Cloud answers with the match ladder
 * (NO_MATCH / OBSERVED / CORROBORATED / MALICIOUS), the canonical contentId
 * level, the identity level when an identity was provided, and the shared
 * (de-identified) evidence. Read-only: never mutates the canonical records or
 * the evidence pool.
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

  if (!isContentIntelEnabled()) {
    return NextResponse.json({ error: 'Content-intel is disabled on this server.' }, { status: 503 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body.' }, { status: 400 });
  }

  const record = (body ?? {}) as { contentId?: unknown; identity?: unknown; signals?: unknown; scannerVersion?: unknown; maxAgeMs?: unknown };

  const contentId = typeof record.contentId === 'string' ? record.contentId : '';
  if (!contentId) {
    return NextResponse.json({ error: 'Missing contentId.' }, { status: 400 });
  }
  if (!normalizeIntegrity(contentId)) {
    return NextResponse.json({ error: 'Malformed contentId.' }, { status: 400 });
  }

  const identity = validateIdentity(record.identity);
  if (identity === null) {
    return NextResponse.json({ error: 'Invalid identity.' }, { status: 400 });
  }
  const signals = validateSignals(record.signals);
  if (signals === null) {
    return NextResponse.json({ error: 'Invalid signals.' }, { status: 400 });
  }

  const rateKey = `${caller.mode}:${caller.subjectId}`;
  const rate = checkMatchRateLimit(rateKey);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: 'Rate limit exceeded. Retry shortly.' },
      { status: 429, headers: { 'Retry-After': String(rate.retryAfterSeconds) } },
    );
  }

  const startedAt = performance.now();
  const result = computeMatch({
    contentId,
    identity: identity ?? undefined,
    signals: signals ?? undefined,
    scannerVersion: typeof record.scannerVersion === 'string' ? record.scannerVersion : undefined,
    maxAgeMs:
      typeof record.maxAgeMs === 'number' && Number.isFinite(record.maxAgeMs) && record.maxAgeMs > 0
        ? record.maxAgeMs
        : undefined,
  });
  const latencyMs = performance.now() - startedAt;

  recordMatchTelemetry({
    state: result.state,
    usable: result.contentIdLevel.usable,
    newBehavior: result.match.newBehaviorSignals.length > 0,
    artifactMismatch: result.identityLevel !== null && result.identityLevel.identityKnown && !result.identityLevel.hasCurrentArtifact,
    latencyMs,
  });

  return NextResponse.json(result);
}
