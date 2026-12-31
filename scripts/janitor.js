/**
 * Sentinel Janitor — Data Retention Enforcement
 * 
 * Purges cloud metadata (scan_jobs, intelligence_events) that exceed
 * each user's plan retention period.
 * 
 * Run via: npm run janitor
 * Or schedule as a cron job (e.g., daily on Railway cron)
 */

import { createClient } from '@supabase/supabase-js';

const SUPABASE_URL = process.env.NEXT_PUBLIC_SUPABASE_URL;
const SUPABASE_SERVICE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!SUPABASE_URL || !SUPABASE_SERVICE_KEY) {
  console.error('Missing Supabase credentials');
  process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY);

const PLAN_RETENTION: Record<string, number> = {
  FREE: 1,
  PRO: 14,
  'PRO QUANTUM': 30,
  ENTERPRISE: 365,
};

async function enforceRetention() {
  console.log('[JANITOR] Starting data retention enforcement...');

  const { data: profiles, error } = await supabase
    .from('profiles')
    .select('id, tier');

  if (error || !profiles) {
    console.error('[JANITOR] Failed to fetch profiles:', error?.message);
    return;
  }

  let totalPurged = 0;

  for (const profile of profiles) {
    const retentionDays = PLAN_RETENTION[profile.tier] || PLAN_RETENTION.FREE;
    const cutoff = new Date();
    cutoff.setDate(cutoff.getDate() - retentionDays);

    // Purge old scan_jobs
    const { data: deletedJobs, error: jobError } = await supabase
      .from('scan_jobs')
      .delete()
      .eq('user_id', profile.id)
      .lt('created_at', cutoff.toISOString());

    if (jobError) {
      console.error(`[JANITOR] Failed to purge scan_jobs for ${profile.id}:`, jobError.message);
    } else {
      totalPurged += deletedJobs?.length || 0;
    }

    // Purge old intelligence_events
    const { data: deletedEvents, error: eventError } = await supabase
      .from('intelligence_events')
      .delete()
      .eq('user_id', profile.id)
      .lt('timestamp', cutoff.toISOString());

    if (eventError) {
      console.error(`[JANITOR] Failed to purge intelligence_events for ${profile.id}:`, eventError.message);
    } else {
      totalPurged += deletedEvents?.length || 0;
    }
  }

  console.log(`[JANITOR] Complete. Purged ${totalPurged} records across ${profiles.length} users.`);
}

enforceRetention().catch(console.error);
