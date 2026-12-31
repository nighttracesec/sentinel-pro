import { NextRequest, NextResponse } from 'next/server';
import { createClient } from '@supabase/supabase-js';
import { timingSafeBearerCompare } from '@/lib/cron-auth';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const BUCKET = 'repository-scan-uploads';

/**
 * Maintenance for the hosted repository-scan queue.
 *
 * Two independent jobs:
 *
 *  1. recover_stuck_repository_scans(): resets PROCESSING rows whose worker
 *     lease expired back to PENDING. Without a caller, a worker that crashed
 *     mid-scan (OOM, deploy, unhandled rejection) left the row PROCESSING
 *     forever and the caller polled a scan that could never finish.
 *
 *  2. Reap orphaned uploads. The worker only deletes an archive after it writes
 *     a terminal state, so an object survives whenever the row never reaches
 *     one: an enqueue that failed after upload, a row removed by an operator, a
 *     worker that lost its lease. Those objects otherwise accumulate in the
 *     bucket indefinitely.
 *
 * The worker's own periodic sweep performs the same recovery every 30s. This
 * cron is the backstop for the case where the worker itself is unreachable, so
 * it must never be the only mechanism.
 */
function getSupabaseAdmin() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error('Missing Supabase admin credentials');
  return createClient(url, key, { auth: { persistSession: false } });
}

export async function GET(request: NextRequest) {
  const expectedToken = process.env.CRON_SECRET;
  if (!expectedToken) {
    console.error('[CRON] CRON_SECRET not configured — rejecting all requests');
    return NextResponse.json({ error: 'Server configuration error' }, { status: 500 });
  }
  if (!timingSafeBearerCompare(request.headers.get('authorization'), expectedToken)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const errors: string[] = [];

  let admin;
  try {
    admin = getSupabaseAdmin();
  } catch (err) {
    console.error('[CRON] repository-scans: Supabase admin unavailable', err);
    return NextResponse.json(
      { success: false, errors: ['Supabase admin credentials unavailable'] },
      { status: 500 },
    );
  }

  // 1. Requeue scans stranded with an expired lease.
  let recovered = 0;
  try {
    const { data, error } = await admin.rpc('recover_stuck_repository_scans');
    if (error) {
      errors.push(`recover_stuck_repository_scans failed: ${error.message}`);
    } else {
      recovered = typeof data === 'number' ? data : Number(data ?? 0);
      if (recovered > 0) {
        console.warn(`[CRON] repository-scans: recovered ${recovered} stuck scan(s)`);
      }
    }
  } catch (err) {
    errors.push(`recover_stuck_repository_scans threw: ${err instanceof Error ? err.message : 'unknown'}`);
  }

  // 2. Reap archives no live scan references.
  let reaped = 0;
  try {
    const storage = admin.storage.from(BUCKET);
    const cutoff = new Date(Date.now() - 60 * 60_000).toISOString();
    const { data: entries, error: listError } = await storage.list('', { limit: 1000 });
    if (listError) {
      errors.push(`archive list failed: ${listError.message}`);
    } else {
      // The Storage SDK types list metadata as `{}`; the object carries
      // created_at / lastModified for upload age.
      type StoredObject = { name: string; metadata?: Record<string, unknown> };
      const objects = (entries ?? []) as StoredObject[];
      const stale = objects
        .filter((e) => e.name !== '.folder')
        .filter((e) => {
          const meta = (e.metadata ?? {}) as Record<string, unknown>;
          const created = (meta.created_at as string | undefined) ?? (meta.lastModified as string | undefined);
          return !created || String(created) <= cutoff;
        })
        .map((e) => e.name);

      if (stale.length > 0) {
        const { data: liveRows, error: rowsError } = await admin
          .from('repository_scans')
          .select('archive_key')
          .in('archive_key', stale.slice(0, 50))
          .in('status', ['PENDING', 'PROCESSING']);
        if (rowsError) {
          // Fail-closed: an unknown set of live references is not an empty set.
          // Skip the purge rather than risk deleting an in-flight upload.
          errors.push(`live-archive lookup failed: ${rowsError.message}`);
        } else {
          const keep = new Set((liveRows || []).map((r: { archive_key: string | null }) => r.archive_key));
          const orphans = stale.slice(0, 50).filter((k) => !keep.has(k));
          if (orphans.length > 0) {
            const { error: removeError } = await storage.remove(orphans);
            if (removeError) {
              errors.push(`archive remove failed: ${removeError.message}`);
            } else {
              reaped = orphans.length;
              console.warn(`[CRON] repository-scans: reaped ${reaped} orphan archive(s)`);
            }
          }
        }
      }
    }
  } catch (err) {
    errors.push(`orphan reap threw: ${err instanceof Error ? err.message : 'unknown'}`);
  }

  // 3. Expire rate-limit bookkeeping rows.
  //
  // consume_rate_limit() only cleans up the calling subject's own dead rows, so
  // a subject that simply stops calling leaves its last window behind
  // forever. This sweep bounds the table. One hour is comfortably longer than
  // any window in use, so no live decision ever depends on a row it deletes.
  let purged = 0;
  try {
    const { data, error } = await admin.rpc('purge_expired_rate_limit_events', {
      p_older_than_ms: 60 * 60_000,
    });
    if (error) {
      errors.push(`purge_expired_rate_limit_events failed: ${error.message}`);
    } else {
      purged = typeof data === 'number' ? data : Number(data ?? 0);
      if (purged > 0) {
        console.log(`[CRON] repository-scans: purged ${purged} expired rate-limit row(s)`);
      }
    }
  } catch (err) {
    errors.push(`purge_expired_rate_limit_events threw: ${err instanceof Error ? err.message : 'unknown'}`);
  }

  return NextResponse.json({ success: errors.length === 0, recovered, reaped, purged, errors });
}