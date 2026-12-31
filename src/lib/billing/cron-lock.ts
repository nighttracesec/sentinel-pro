import type { SupabaseClient } from '@supabase/supabase-js';

export const CRON_LOCK_DEFAULT_TTL_MS = 15 * 60 * 1000;

export interface CronLock {
  runId: string;
}

/**
 * Acquire a mutual-exclusion lock for a scheduled job. Returns null when another
 * run holds a non-expired lock (the caller should skip this run). The lock is
 * released automatically by its expiry if the process dies; releaseCronLock()
 * only ever removes a lock we still own.
 */
export async function acquireCronLock(
  admin: SupabaseClient,
  name: string,
  ttlMs: number = CRON_LOCK_DEFAULT_TTL_MS,
): Promise<CronLock | null> {
  const ttlSeconds = Math.max(1, Math.round(ttlMs / 1000));
  try {
    const { data, error } = await admin.rpc('acquire_cron_lock', {
      p_name: name,
      p_ttl_seconds: ttlSeconds,
    });
    if (error) {
      console.error(`[CRON LOCK] acquire(${name}) failed:`, error.message);
      return null;
    }
    return typeof data === 'string' && data.length > 0 ? { runId: data } : null;
  } catch (e) {
    console.error(`[CRON LOCK] acquire(${name}) threw:`, e);
    return null;
  }
}

export async function releaseCronLock(
  admin: SupabaseClient,
  name: string,
  lock: CronLock,
): Promise<void> {
  try {
    await admin.rpc('release_cron_lock', { p_name: name, p_run_id: lock.runId });
  } catch (e) {
    console.error(`[CRON LOCK] release(${name}) threw:`, e);
  }
}
