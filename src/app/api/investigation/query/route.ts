/**
 * Sentinel: Investigation API — query gateway.
 *
 * Read-only investigation surface for authenticated CLI/Oracle agents.
 * A bearer API token resolves to a typed LOCAL_INVESTIGATOR principal; the
 * closed registry dispatches only the 5 documented operations behind the
 * admin/plan/session gates. See @/lib/investigation/registry.
 */
import { NextRequest, NextResponse } from 'next/server';
import type { SupabaseClient } from '@supabase/supabase-js';
import { getSupabaseAdmin } from '@/lib/admin';
import { resolveInvestigationPrincipal } from '@/lib/investigation/principal';
import { dispatchInvestigationOp } from '@/lib/investigation/registry';
import { createSessionBudget } from '@/lib/investigation/session';
import {
  loadOrCreateInvestigationSession,
  saveInvestigationSession,
} from '@/lib/investigation/session_store';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  const authorization = request.headers.get('authorization') ?? '';
  const bearerToken = authorization.startsWith('Bearer ')
    ? authorization.slice('Bearer '.length).trim()
    : null;

  const principal = bearerToken ? await resolveInvestigationPrincipal(bearerToken) : null;
  if (!principal) {
    return NextResponse.json({ ok: false, error: 'FORBIDDEN' }, { status: 403 });
  }

  let supabase: SupabaseClient | undefined;
  try {
    supabase = getSupabaseAdmin();
  } catch {
    supabase = undefined;
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ ok: false, error: 'VALIDATION' }, { status: 400 });
  }

  const record = (body ?? {}) as { operation?: unknown; input?: unknown };
  const operation = typeof record.operation === 'string' ? record.operation : '';
  const input = record.input && typeof record.input === 'object' && !Array.isArray(record.input)
    ? (record.input as Record<string, unknown>)
    : {};

  if (!operation) {
    return NextResponse.json({ ok: false, error: 'VALIDATION' }, { status: 400 });
  }

  // The composed session budget is keyed to the TOKEN (INV-19), so an agent
  // cannot reset its limits by re-issuing requests. Callers without a token id
  // (tests, in-process dispatch) fall back to a fresh per-request budget.
  const session = principal.owner.tokenId
    ? await loadOrCreateInvestigationSession(principal.owner.tokenId)
    : createSessionBudget();

  const result = await dispatchInvestigationOp(operation, input, {
    principal,
    session,
    supabase,
  });

  if (principal.owner.tokenId && result.status === 200) {
    // Counter persistence is best-effort: a ledger write must not fail an
    // operation the store already authorized. The conditional upsert bounds the
    // blast radius to this token's remaining budget.
    try {
      await saveInvestigationSession(principal.owner.tokenId, session);
    } catch {
      // intentionally ignored
    }
  }

  return NextResponse.json(result.body, { status: result.status });
}
