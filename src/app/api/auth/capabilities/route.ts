import { NextRequest, NextResponse } from 'next/server';
import { validateApiToken } from '@/lib/auth/api-tokens';
import { buildCapabilitiesEnvelope } from '@/lib/auth/capabilities';
import { getEffectivePlan } from '@/lib/plan-gate';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

/**
 * GET /api/auth/capabilities — capability + quota envelope for a bearer API
 * token (CLI, Oracle). Resolves the token's plan via getEffectivePlan
 * (Supabase first, local fallback) and answers with the consumer envelope.
 */
export async function GET(request: NextRequest) {
  const authorization = request.headers.get('authorization') ?? '';
  const token = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).trim()
    : '';

  if (!token) {
    return NextResponse.json({ error: 'Invalid or expired API token.' }, { status: 401 });
  }

  // A store outage is a 503, never a 500 and never an authorization.
  let validated: Awaited<ReturnType<typeof validateApiToken>>;
  try {
    validated = await validateApiToken(token);
  } catch {
    return NextResponse.json({ error: 'Authentication backend unavailable.' }, { status: 503 });
  }
  if (!validated) {
    return NextResponse.json({ error: 'Invalid or expired API token.' }, { status: 401 });
  }

  const plan = await getEffectivePlan(validated.subjectId);
  // Public origin of THIS deployment (request origin when present, else nextUrl).
  // Consumers (CLI, Oracle) open it when the subject has no active subscription.
  const origin = request.headers.get('origin') ?? request.nextUrl.origin;
  const landingUrl = origin ? `${origin}/#pricing` : null;
  const envelope = buildCapabilitiesEnvelope({
    subjectId: validated.subjectId,
    plan,
    tokenExpiresAt: validated.expiresAt,
    landingUrl,
  });

  return NextResponse.json(envelope, { status: 200 });
}
