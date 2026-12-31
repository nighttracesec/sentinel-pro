import { NextRequest, NextResponse } from 'next/server';
import { getAuthUser } from '@/lib/plan-gate';
import { csrfGuard } from '@/lib/csrf';
import { createApiToken, listApiTokensForSubject } from '@/lib/auth/api-tokens';
import { createAuditLog } from '@/lib/audit';
import { getSupabaseAdmin } from '@/lib/admin';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const MIN_EXPIRY_DAYS = 1;
const MAX_EXPIRY_DAYS = 365;
const KNOWN_SCOPES = new Set(['consumer', 'scan', 'lookup', 'contribute', 'oracle']);

// Labels are operator-facing identifiers (shown in the CLI, in config.json, in
// audit rows). Spaces and punctuation make them ambiguous to copy out of a log
// or type into a config file, so restrict to slug characters and require one.
const LABEL_PATTERN = /^[A-Za-z0-9_-]+$/;
const MAX_LABEL_LENGTH = 80;

async function requireSubject(): Promise<{ ok: true; subjectId: string } | NextResponse> {
  const user = await getAuthUser();
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized.' }, { status: 401 });
  }
  return { ok: true, subjectId: user.subjectId };
}

/**
 * GET /api/access/tokens — list the caller's own API tokens (CLI/Oracle).
 * Own-tokens only; never leaks raw tokens or hashes.
 */
export async function GET() {
  const gate = await requireSubject();
  if (!('subjectId' in gate)) return gate;

  try {
    const tokens = await listApiTokensForSubject(gate.subjectId);
    return NextResponse.json({ tokens }, { status: 200 });
  } catch {
    return NextResponse.json({ error: 'Token store unavailable.' }, { status: 503 });
  }
}

/**
 * POST /api/access/tokens — self-service mint for the authenticated user's own
 * CLI/Oracle connection. Raw token returned exactly once; only its sha256 hash
 * is persisted. Scope and expiry are clamped so a leaked token cannot outlive
 * 365 days or reach capabilities the user did not select.
 */
export async function POST(request: NextRequest) {
  const csrf = csrfGuard(request);
  if (csrf) return csrf;

  const gate = await requireSubject();
  if (!('subjectId' in gate)) return gate;
  const subjectId = gate.subjectId;

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body.' }, { status: 400 });
  }

  const record = (body ?? {}) as {
    label?: unknown;
    scopes?: unknown;
    expiresInDays?: unknown;
  };

  let scopes: string[] | undefined;
  if (record.scopes !== undefined && record.scopes !== null) {
    if (!Array.isArray(record.scopes)) {
      return NextResponse.json({ error: 'scopes must be an array.' }, { status: 400 });
    }
    const normalized = [...new Set(record.scopes.map((s) => String(s)))];
    if (!normalized.every((s) => KNOWN_SCOPES.has(s))) {
      return NextResponse.json(
        { error: `Unknown scope. Allowed: ${[...KNOWN_SCOPES].join(', ')}.` },
        { status: 400 },
      );
    }
    if (normalized.length === 0) {
      return NextResponse.json({ error: 'At least one scope is required.' }, { status: 400 });
    }
    scopes = normalized;
  }

  // Checked after scopes on purpose: an unknown scope must still report the
  // scope error even when the label is also missing.
  if (record.label === undefined || record.label === null) {
    return NextResponse.json({ error: 'label is required.' }, { status: 400 });
  }
  if (typeof record.label !== 'string') {
    return NextResponse.json({ error: 'label must be a string.' }, { status: 400 });
  }
  const label = record.label.trim();
  if (label.length === 0) {
    return NextResponse.json({ error: 'label is required.' }, { status: 400 });
  }
  if (!LABEL_PATTERN.test(label)) {
    return NextResponse.json(
      { error: 'label must use only letters, digits, underscores or hyphens (no spaces).' },
      { status: 400 },
    );
  }
  if (label.length > MAX_LABEL_LENGTH) {
    return NextResponse.json(
      { error: `label must be ${MAX_LABEL_LENGTH} characters or fewer.` },
      { status: 400 },
    );
  }

  let expiresInDays = 90;
  if (typeof record.expiresInDays === 'number' && Number.isFinite(record.expiresInDays)) {
    expiresInDays = Math.max(MIN_EXPIRY_DAYS, Math.min(MAX_EXPIRY_DAYS, Math.floor(record.expiresInDays)));
  }

  let created: Awaited<ReturnType<typeof createApiToken>>;
  try {
    created = await createApiToken({
      subjectId,
      label,
      expiresInDays,
      scopes,
    });
  } catch {
    return NextResponse.json({ error: 'Token store unavailable.' }, { status: 503 });
  }

  const admin = getSupabaseAdmin();
  await createAuditLog(admin, {
    user_id: subjectId,
    action: 'API_TOKEN_CREATED',
    resource_type: 'AUTH',
    resource_id: created.id,
    metadata: { label: label ?? null, scopes: scopes ?? ['consumer'], expiresInDays },
  });

  return NextResponse.json(
    {
      token: created.token,
      id: created.id,
      label: label ?? null,
      scopes: scopes ?? ['consumer'],
      expiresAt: created.expiresAt,
    },
    { status: 201 },
  );
}