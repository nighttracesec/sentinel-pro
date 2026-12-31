'use strict';

/**
 * Resolve billing context for a scan job.
 *
 * Abstracts whether the source is:
 *   - app_installations.billing_user_id → profiles.tier (GitHub App jobs)
 *   - profiles.tier directly (manual/scheduled jobs)
 *
 * The caller should not care which path was taken.
 *
 * @param {object} queue  - SupabaseJobQueue instance (has this.supabase)
 * @param {object} job    - Scan job row from scan_jobs table
 * @returns {Promise<{tier: string, billingUserId: string | null}>}
 */
async function resolveBillingContext(queue, job) {
  if (job.user_id === 'github-app') {
    if (!job.installation_id) {
      return { tier: 'FREE', billingUserId: null };
    }
    const { data: inst } = await queue.supabase
      .from('app_installations')
      .select('billing_user_id')
      .eq('id', job.installation_id)
      .maybeSingle();
    if (inst?.billing_user_id) {
      const { data: profile } = await queue.supabase
        .from('profiles')
        .select('tier')
        .eq('id', inst.billing_user_id)
        .maybeSingle();
      return { tier: profile?.tier || 'FREE', billingUserId: inst.billing_user_id };
    }
    return { tier: 'FREE', billingUserId: null };
  }
  const { data: profile } = await queue.supabase
    .from('profiles')
    .select('tier')
    .eq('id', job.user_id)
    .maybeSingle();
  return { tier: profile?.tier || 'FREE', billingUserId: job.user_id };
}

module.exports = { resolveBillingContext };
