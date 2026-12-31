import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@/utils/supabase/server';
import { validateApiToken } from '@/lib/auth/api-tokens';
import { sanitizeEventFilter } from '@/lib/machine-tracking';
import { getSupabaseAdmin } from '@/lib/admin';
import { getGroupAccess } from '@/lib/groups/service';
import { isMissingSchemaError } from '@/lib/machine-activity';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * GET /api/events/history
 *
 * Dual authorization:
 *   1. Supabase Auth session (for web dashboard) -> scoped to `user.id`.
 *   2. Bearer API Token (for external clients) -> verified via `validateApiToken()`
 *      and MUST carry explicit `'events:read'` scope -> scoped strictly to `token.subjectId`.
 *
 * Optional `?group_id=<uuid>` scopes the query to a collaboration group after
 * verifying `getGroupAccess(ownerId, groupId, 'VIEW_ACTIVITY')` (404 otherwise).
 * `user_id` query params and machine headers are never trusted as auth proof.
 */
export async function GET(request: NextRequest) {
  try {
    let ownerId: string | null = null;
    const authHeader = request.headers.get('authorization');

    if (authHeader?.startsWith('Bearer ')) {
      const rawToken = authHeader.slice(7).trim();
      if (!rawToken) {
        return NextResponse.json({ error: 'Invalid Bearer token' }, { status: 401 });
      }
      const validToken = await validateApiToken(rawToken);
      if (!validToken) {
        return NextResponse.json({ error: 'Unauthorized or expired token' }, { status: 401 });
      }
      const canReadEvents = validToken.scopes.includes('events:read');
      if (!canReadEvents) {
        return NextResponse.json(
          { error: 'Forbidden: token lacks explicit events:read scope' },
          { status: 403 }
        );
      }
      ownerId = validToken.subjectId;
    }

    const supabase = await createClient();

    if (!ownerId) {
      const {
        data: { user },
        error: authError,
      } = await supabase.auth.getUser();

      if (authError || !user) {
        return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
      }
      ownerId = user.id;
    }

    const filter = sanitizeEventFilter(request.nextUrl.searchParams);
    const safeLimit = filter.limit ?? 50;

    const groupIdParam = request.nextUrl.searchParams.get('group_id');
    let authorizedGroupId: string | null = null;
    if (groupIdParam !== null) {
      const trimmed = groupIdParam.trim();
      if (!UUID_RE.test(trimmed)) {
        return NextResponse.json({ error: 'Invalid group_id' }, { status: 400 });
      }
      const access = await getGroupAccess(ownerId, trimmed, 'VIEW_ACTIVITY');
      if (!access) {
        return NextResponse.json({ error: 'Group not found.' }, { status: 404 });
      }
      authorizedGroupId = trimmed;
    }

    type Chain = {
      eq: (col: string, val: unknown) => Chain;
      gte: (col: string, val: unknown) => Chain;
      lte: (col: string, val: unknown) => Chain;
      or: (expr: string) => Chain;
      order: (col: string, opts: { ascending: boolean }) => Chain;
      limit: (n: number) => unknown;
    };

    const applyFilters = (query: Chain, forActivityTable: boolean): Chain => {
      let q = query;
      if (filter.machineName) q = q.eq('machine_name', filter.machineName);
      if (filter.clientIp) q = q.eq('client_ip', filter.clientIp);
      if (filter.module) q = q.eq('module', filter.module);
      if (filter.fromIso) q = q.gte('created_at', filter.fromIso);
      if (filter.toIso) q = q.lte('created_at', filter.toIso);
      if (filter.search) {
        const escaped = filter.search.replace(/[%_]/g, '\\$&');
        q = q.or(
          forActivityTable
            ? `machine_name.ilike.%${escaped}%,module.ilike.%${escaped}%,resource.ilike.%${escaped}%`
            : `machine_name.ilike.%${escaped}%,module.ilike.%${escaped}%`
        );
      }
      return q;
    };

    const activityDb = authorizedGroupId ? getSupabaseAdmin() : supabase;
    const activityBase = applyFilters(
      activityDb
        .from('machine_activity_events')
        .select('id, user_id, group_id, machine_name, client_ip, module, event_type, resource, api_calls, created_at')
        .eq(authorizedGroupId ? 'group_id' : 'user_id', authorizedGroupId ?? ownerId) as unknown as Chain,
      true,
    );
    const activityResult = (await activityBase
      .order('created_at', { ascending: false })
      .limit(safeLimit)) as { data: unknown[] | null; error: unknown };

    if (!activityResult.error) {
      return NextResponse.json({
        events: activityResult.data ?? [],
        filter,
        count: activityResult.data?.length ?? 0,
        ...(authorizedGroupId ? { group_id: authorizedGroupId } : {}),
      });
    }

    if (!isMissingSchemaError(activityResult.error)) {
      return NextResponse.json({ error: 'Failed to query event history' }, { status: 500 });
    }

    if (authorizedGroupId) {
      return NextResponse.json({
        events: [],
        filter,
        count: 0,
        group_id: authorizedGroupId,
        warning: 'Event tracking table is not available yet.',
      });
    }

    const legacyBase = applyFilters(
      supabase
        .from('usage_logs')
        .select('id, user_id, machine_name, client_ip, module, api_calls, created_at')
        .eq('user_id', ownerId) as unknown as Chain,
      false,
    );
    const legacyResult = (await legacyBase
      .order('created_at', { ascending: false })
      .limit(safeLimit)) as { data: unknown[] | null; error: unknown };

    if (legacyResult.error) {
      return NextResponse.json({ error: 'Failed to query event history' }, { status: 500 });
    }

    return NextResponse.json({
      events: legacyResult.data ?? [],
      filter,
      count: legacyResult.data?.length ?? 0,
    });
  } catch {
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
