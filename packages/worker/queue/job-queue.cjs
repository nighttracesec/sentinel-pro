'use strict';

const { createClient } = require('@supabase/supabase-js');

class SupabaseJobQueue {
  constructor(supabaseUrl, supabaseKey) {
    if (!supabaseUrl || !supabaseKey) {
      throw new Error('SupabaseJobQueue: Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY');
    }
    this.supabase = createClient(supabaseUrl, supabaseKey);
    this.table = 'scan_jobs';
  }

  async dequeue() {
    const { data, error } = await this.supabase.rpc('claim_pending_job');

    if (error) {
      console.error('[JOB-QUEUE] RPC claim_pending_job failed:', error.message);
      return null;
    }

    const job = Array.isArray(data) ? data[0] : data;
    if (!job || !job.id) return null;

    return job;
  }

  async heartbeat(jobId) {
    const { data, error } = await this.supabase.rpc('heartbeat_job', { p_job_id: jobId });
    if (error) {
      console.error(`[JOB-QUEUE] heartbeat(${jobId}) failed:`, error.message);
      return false;
    }
    return data === true;
  }

  async complete(jobId, result, leaseToken) {
    const { data: existing } = await this.supabase
      .from(this.table)
      .select('metadata')
      .eq('id', jobId)
      .single();

    const mergedMetadata = {
      ...(existing?.metadata || {}),
      ...(result.metadata || {}),
    };

    const updates = {
      status: result.status || 'COMPLETED',
      metadata: mergedMetadata,
      claimed_until: null,
      updated_at: new Date().toISOString(),
    };

    if (result.error_message) {
      updates.error_message = result.error_message;
    }

    // G3-B: the completion transition must be WON atomically — only a worker
    // whose job is still PROCESSING (with its own lease) may complete it. The
    // caller only publishes a verdict if this returns true.
    let chain = this.supabase
      .from(this.table)
      .update(updates)
      .eq('id', jobId)
      .eq('status', 'PROCESSING');
    if (leaseToken) chain = chain.eq('metadata->>worker_lease', leaseToken);

    const { data, error } = await chain.select('id');
    if (error) throw error;

    const won = Array.isArray(data) && data.length > 0;

    if (won) {
      const { data: verify } = await this.supabase
        .from(this.table)
        .select('status')
        .eq('id', jobId)
        .single();
      if (verify && verify.status !== (result.status || 'COMPLETED')) {
        console.warn(`[JOB-QUEUE] complete(${jobId}): status is ${verify.status}, not ${result.status || 'COMPLETED'} — job was changed by another process`);
      }
    } else {
      console.warn(`[JOB-QUEUE] complete(${jobId}): completion transition NOT won — job is no longer PROCESSING (or lease changed). No verdict should be published.`);
    }

    return won;
  }

  async isProcessing(jobId, leaseToken) {
    let chain = this.supabase
      .from(this.table)
      .select('id')
      .eq('id', jobId)
      .eq('status', 'PROCESSING');
    if (leaseToken) chain = chain.eq('metadata->>worker_lease', leaseToken);
    const { data, error } = await chain.maybeSingle();
    if (error) return false;
    return !!data;
  }

  async fail(jobId, errorMessage) {
    const { error } = await this.supabase
      .from(this.table)
      .update({
        status: 'FAILED',
        error_message: errorMessage || 'Unknown error',
        claimed_until: null,
        updated_at: new Date().toISOString(),
      })
      .eq('id', jobId);
    if (error) throw error;
  }

  async retry(jobId) {
    const { data: job } = await this.supabase
      .from(this.table)
      .select('metadata')
      .eq('id', jobId)
      .single();

    const metadata = job?.metadata || {};
    const retries = (metadata.retry_count || 0) + 1;
    const maxRetries = 3;
    if (retries > maxRetries) {
      await this.fail(jobId, 'Max retries exceeded');
      return false;
    }

    const backoffMs = Math.min(1000 * Math.pow(2, retries), 30000);
    const { error } = await this.supabase
      .from(this.table)
      .update({
        status: 'PENDING',
        metadata: { ...metadata, retry_count: retries, retry_at: new Date(Date.now() + backoffMs).toISOString() },
        claimed_until: null,
        updated_at: new Date().toISOString(),
      })
      .eq('id', jobId)
      .eq('status', 'PROCESSING');
    if (error) throw error;
    return true;
  }

  async updateMetadata(jobId, patch) {
    const { data: existing } = await this.supabase
      .from(this.table)
      .select('metadata')
      .eq('id', jobId)
      .single();

    const mergedMetadata = {
      ...(existing?.metadata || {}),
      ...patch,
    };

    const { error } = await this.supabase
      .from(this.table)
      .update({ metadata: mergedMetadata, updated_at: new Date().toISOString() })
      .eq('id', jobId);
    if (error) throw error;
  }

  onJob(listener) {
    const channel = this.supabase.channel('worker_job_listener')
      .on(
        'postgres_changes',
        {
          event: 'INSERT',
          schema: 'public',
          table: this.table,
          filter: "status=eq.PENDING",
        },
        () => {
          listener();
        }
      )
      .subscribe((status) => {
        if (status === 'SUBSCRIBED') {
          console.log('[JOB-QUEUE] Realtime connected. Listening for PENDING jobs...');
        }
      });
    return () => {
      this.supabase.removeChannel(channel);
    };
  }

  async replayPending() {
    const { data: jobs, error } = await this.supabase
      .from(this.table)
      .select('id')
      .eq('status', 'PENDING')
      .order('scan_priority', { ascending: true })
      .order('created_at', { ascending: true });
    if (error) throw error;
    return (jobs || []).length;
  }
}

module.exports = { SupabaseJobQueue };
