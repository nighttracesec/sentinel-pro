import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { isAdmin } from '@/lib/admin';
import { csrfGuard } from '@/lib/csrf';
import { createApiToken, listApiTokens } from '@/lib/auth/api-tokens';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const MIN_EXPIRY_DAYS = 1;
const MAX_EXPIRY_DAYS = 1095;

async function requireAdmin(): Promise<{ ok: true } | NextResponse> {
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized.' }, { status: 401 });
  }
  if (!isAdmin(user.email ?? null, user.subjectId)) {
    return NextResponse.json({ error: 'Unauthorized.' }, { status: 401 });
  }
  return { ok: true };
}

/**
 * GET /api/admin/api-tokens — list tokens for the current admin. Never leaks
 * raw tokens or token hashes (see listApiTokens).
 */
export async function GET() {
  const gate = await requireAdmin();
  // NOTE: `'ok' in gate` is NOT a valid discriminator here — NextResponse is a
  // Response, which always exposes an `ok` property, so an unauthorized
  // response would silently fall through the guard. Compare the value instead.
  if (gate.ok !== true) return gate;

  try {
    return NextResponse.json({ tokens: await listApiTokens() }, { status: 200 });
  } catch {
    return NextResponse.json({ error: 'Token store unavailable.' }, { status: 503 });
  }
}

/**
 * POST /api/admin/api-tokens — mint a new API token. The raw token is returned
 * exactly once here; only its sha256 hash is persisted.
 */
export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const gate = await requireAdmin();
  if (gate.ok !== true) return gate;

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body.' }, { status: 400 });
  }

  const record = (body ?? {}) as { subjectId?: unknown; label?: unknown; expiresInDays?: unknown };
  if (typeof record.subjectId !== 'string' || record.subjectId.length === 0) {
    return NextResponse.json({ error: 'subjectId is required.' }, { status: 400 });
  }

  const label = typeof record.label === 'string' ? record.label : undefined;
  let expiresInDays = 365;
  if (typeof record.expiresInDays === 'number' && Number.isFinite(record.expiresInDays)) {
    expiresInDays = Math.max(MIN_EXPIRY_DAYS, Math.min(MAX_EXPIRY_DAYS, Math.floor(record.expiresInDays)));
  }

  let created: Awaited<ReturnType<typeof createApiToken>>;
  try {
    created = await createApiToken({ subjectId: record.subjectId, label, expiresInDays });
  } catch {
    return NextResponse.json({ error: 'Token store unavailable.' }, { status: 503 });
  }

  return NextResponse.json(
    {
      token: created.token,
      id: created.id,
      label: label ?? null,
      expiresAt: created.expiresAt,
      subjectId: record.subjectId,
    },
    { status: 201 },
  );
}
