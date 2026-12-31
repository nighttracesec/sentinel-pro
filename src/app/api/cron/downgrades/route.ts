import { NextRequest, NextResponse } from 'next/server';
import type { SupabaseClient } from '@supabase/supabase-js';
import { createClient } from '@supabase/supabase-js';
import { sendAlert } from '@/lib/notifier';
import { getDb } from '@/lib/local-db';
import { getCapabilities } from '@/utils/capabilities';
import { applyTransition } from '@/lib/billing/service';
import { acquireCronLock, releaseCronLock } from '@/lib/billing/cron-lock';
import { recoverStuckWebhookEvents } from '@/lib/billing/webhook-idempotency';
import { timingSafeBearerCompare } from '@/lib/cron-auth';

function getSupabaseAdmin() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error('Missing Supabase admin credentials');
  return createClient(url, key);
}

/**
 * Requeue scan_jobs stranded in PROCESSING (a worker crashed between claim and
 * heartbeat expiry) so claim_pending_job picks them up again. Best-effort;
 * returns the number of recovered jobs (0 when unavailable or none stuck).
 */
async function recoverStuckScanJobs(admin: SupabaseClient): Promise<number> {
  try {
    const { data, error } = await admin.rpc('recover_stuck_jobs');
    if (error) return 0;
    return typeof data === 'number' ? data : 0;
  } catch {
    return 0;
  }
}

export async function GET(request: NextRequest) {
  const expectedToken = process.env.CRON_SECRET;
  if (!expectedToken) {
    console.error('[CRON] CRON_SECRET not configured — rejecting all requests');
    return NextResponse.json({ error: 'Server configuration error' }, { status: 500 });
  }
  const authHeader = request.headers.get('authorization');
  if (!timingSafeBearerCompare(authHeader, expectedToken)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const admin = getSupabaseAdmin();

  // Mutual exclusion: overlapping runs must not double-apply DOWNGRADE.
  const lock = await acquireCronLock(admin, 'downgrades');
  if (!lock) {
    console.warn('[CRON] Another downgrades run is in progress — skipping this execution.');
    return NextResponse.json({ success: true, skipped: 'already-running' });
  }

  // Best-effort: reclaim webhook events stuck in PROCESSING (a delivery crashed
  // between claim and finish) so PayPal re-deliveries reprocess them.
  try {
    const recovered = await recoverStuckWebhookEvents(admin);
    if (recovered > 0) {
      console.warn(`[CRON] Recovered ${recovered} stuck webhook event(s) (stale lease).`);
    }
  } catch {
    // best-effort sweep; claim_webhook_event also self-recovers stale rows per event
  }

  // Best-effort: requeue scan_jobs stranded in PROCESSING (a worker crashed
  // between claim and heartbeat expiry) so the next claim re-scans them.
  try {
    const recoveredJobs = await recoverStuckScanJobs(admin);
    if (recoveredJobs > 0) {
      console.warn(`[CRON] Recovered ${recoveredJobs} stuck scan job(s) (expired lease).`);
    }
  } catch {
    // best-effort sweep; claim_pending_job also self-recovers stale rows per claim
  }

  try {
    const errors: string[] = [];
    let downgrades = 0;
    let purged = 0;
    let retentionPurged = 0;

    // 1. Process scheduled downgrades
    const { data: scheduledProfiles, error: fetchError } = await admin
      .from('profiles')
      .select('id, tier, scheduled_tier, subscription_end')
      .not('scheduled_tier', 'is', null)
      .not('subscription_end', 'is', null)
      .lt('subscription_end', new Date().toISOString());

    if (fetchError) {
      errors.push('Failed to fetch scheduled profiles');
      sendAlert({ severity: 'error', title: 'Cron downgrades: fetch failed', message: `Could not fetch scheduled profiles`, metadata: { error: fetchError.message } });
    } else if (scheduledProfiles) {
      for (const profile of scheduledProfiles) {
        try {
          const result = await applyTransition({
            userId: profile.id,
            event: 'DOWNGRADE',
            origin: 'cron',
            fromTier: profile.tier,
            toTier: profile.scheduled_tier,
            clearScheduledTier: true,
            reason: 'scheduled downgrade applied after subscription_end',
            auditAction: 'CRON_DOWNGRADE',
            auditResourceType: 'BILLING',
          }, admin);

          if (!result.success) throw new Error(result.error ?? 'applyTransition failed');
          downgrades++;
        } catch (e) {
          console.error(`[CRON] Downgrade failed for ${profile.id}:`, e);
          errors.push(`Downgrade failed for user ${profile.id.substring(0, 8)}...`);
          sendAlert({ severity: 'warning', title: 'Cron downgrade failed', message: `User could not be downgraded`, metadata: { error: e instanceof Error ? e.message : 'unknown' } });
        }
      }
    }

    // 2. Purge soft-deleted scan_jobs older than 30 days
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
    const { data: oldScans, error: oldScansError } = await admin
      .from('scan_jobs')
      .select('id')
      .not('deleted_at', 'is', null)
      .lt('deleted_at', thirtyDaysAgo);

    // Fail-closed: a failed query is NOT an empty set. Abort the purge and
    // surface it explicitly instead of silently skipping retention.
    if (oldScansError) {
      errors.push('Failed to fetch old scan records for purge');
      sendAlert({ severity: 'warning', title: 'Cron purge: fetch failed', message: `Could not fetch old scan records`, metadata: { error: oldScansError.message } });
    } else if (oldScans && oldScans.length > 0) {
      const ids = oldScans.map(s => s.id);
      const { error: purgeError } = await admin
        .from('scan_jobs')
        .delete()
        .in('id', ids);

      if (purgeError) {
        errors.push('Failed to purge old scan records');
        sendAlert({ severity: 'warning', title: 'Cron purge failed', message: `Could not purge ${ids.length} old scan records`, metadata: { error: purgeError.message } });
      } else {
        purged = ids.length;
      }
    }

    // 3. Enforce data retention per plan
    const { data: allProfiles, error: allProfilesError } = await admin
      .from('profiles')
      .select('id, tier');

    // Fail-closed: never run retention over an incomplete dataset. A failed
    // fetch aborts retention, is surfaced explicitly, and flags the run.
    if (allProfilesError) {
      errors.push('Failed to fetch profiles for retention');
      sendAlert({
        severity: 'error',
        title: 'Cron retention: fetch failed',
        message: 'Could not fetch profiles for retention',
        metadata: { error: allProfilesError.message },
      });
    } else if (allProfiles) {
      for (const profile of allProfiles) {
        const retentionDays = getCapabilities(profile.tier).RETENTION_DAYS;
        if (retentionDays <= 0) continue;

        const cutoffDate = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000).toISOString();

        // Purge scan_jobs older than retention (not pinned, not soft-deleted)
        const { data: expiredScans, error: expiredScansError } = await admin
          .from('scan_jobs')
          .select('id')
          .eq('user_id', profile.id)
          .lt('created_at', cutoffDate)
          .eq('is_pinned', 0)
          .is('deleted_at', null);

        // Fail-closed: a failed query is NOT an empty set. Abort this user's
        // scan purge and report it; the audit_logs purge below still runs as an
        // independent operation, and every failure is surfaced individually.
        if (expiredScansError) {
          errors.push(`Retention scan query failed for user ${profile.id.substring(0, 8)}...`);
          sendAlert({ severity: 'warning', title: 'Cron retention: scan query failed', message: `Could not query expired scan_jobs`, metadata: { error: expiredScansError.message } });
        } else if (expiredScans && expiredScans.length > 0) {
          const scanIds = expiredScans.map(s => s.id);
          const { error: retentionError } = await admin
            .from('scan_jobs')
            .delete()
            .in('id', scanIds);

          if (retentionError) {
            errors.push(`Retention purge failed for user ${profile.id.substring(0, 8)}...`);
            sendAlert({ severity: 'warning', title: 'Cron retention purge failed', message: `Could not purge ${scanIds.length} expired scan_jobs`, metadata: { error: retentionError.message } });
          } else {
            retentionPurged += scanIds.length;
          }
        }

        // Purge audit_logs older than retention
        const { error: auditError } = await admin
          .from('audit_logs')
          .delete()
          .eq('user_id', profile.id)
          .lt('created_at', cutoffDate);

        if (auditError) {
          errors.push(`Audit log retention purge failed for user ${profile.id.substring(0, 8)}...`);
          sendAlert({ severity: 'warning', title: 'Cron audit purge failed', message: `Could not purge audit_logs`, metadata: { error: auditError.message } });
        }

        // SQLite local retention cleanup (best-effort)
        try {
          const db = getDb();
          db.prepare(`DELETE FROM scan_jobs WHERE user_id = ? AND is_pinned = 0 AND created_at < datetime('now', '-' || ? || ' days')`).run(profile.id, retentionDays);
          db.prepare(`DELETE FROM audit_logs WHERE user_id = ? AND created_at < datetime('now', '-' || ? || ' days')`).run(profile.id, retentionDays);
        } catch { /* best-effort */ }
      }
    }

    return NextResponse.json({ success: errors.length === 0, downgrades, purged, retentionPurged, errors });
  } finally {
    await releaseCronLock(admin, 'downgrades', lock);
  }
}
