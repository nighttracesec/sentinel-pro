import { createClient } from '@supabase/supabase-js';

export const REPOSITORY_SCAN_BUCKET = 'repository-scan-uploads';

/**
 * Queue wrapper for the hosted repository-scan pipeline (P0-7). Mirrors
 * SupabaseJobQueue but targets `repository_scans` and its RPCs. All lease
 * decisions live in the database (claim_repository_scan mints the lease,
 * complete_repository_scan is lease-guarded); this class never writes status
 * directly, so a stale worker cannot override a cancelled/reassigned scan.
 */
class RepositoryScanQueue {
  constructor(supabaseUrl, supabaseKey) {
    if (!supabaseUrl || !supabaseKey) {
      throw new Error('RepositoryScanQueue: Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY');
    }
    this.supabase = createClient(supabaseUrl, supabaseKey);
    this.table = 'repository_scans';
    this.bucket = REPOSITORY_SCAN_BUCKET;
  }

  async dequeue() {
    const { data, error } = await this.supabase.rpc('claim_repository_scan');
    if (error) {
      // A failed claim must never look like an empty queue. Returning null here
      // is indistinguishable from "nothing to do", so a worker whose key is not
      // service_role (RLS hides every row and the RPC is revoked), or a missing
      // EXECUTE grant, leaves scans stuck in PENDING with no trace in the logs.
      // Throwing makes the failure loud; callers log it and the sweep retries.
      const err = new Error(`claim_repository_scan failed: ${error.message}`);
      err.code = 'REPO_SCAN_CLAIM_FAILED';
      throw err;
    }
    const scan = Array.isArray(data) ? data[0] : data;
    if (!scan || !scan.id) return null;
    return scan;
  }

  async heartbeat(scanId, lease) {
    const { data, error } = await this.supabase.rpc('heartbeat_repository_scan', {
      p_scan_id: scanId,
      p_lease: lease,
    });
    if (error) {
      console.error(`[REPO-SCAN-QUEUE] heartbeat(${scanId}) failed:`, error.message);
      return false;
    }
    return data === true;
  }

  async complete(scanId, lease, status, result, errorMessage) {
    const { data, error } = await this.supabase.rpc('complete_repository_scan', {
      p_scan_id: scanId,
      p_lease: lease,
      p_status: status,
      p_result: result ?? null,
      p_error: errorMessage ?? null,
    });
    if (error) {
      console.error(`[REPO-SCAN-QUEUE] complete(${scanId}) failed:`, error.message);
      return false;
    }
    return data === true;
  }

  async isProcessing(scanId, lease) {
    const { data, error } = await this.supabase
      .from(this.table)
      .select('id')
      .eq('id', scanId)
      .eq('status', 'PROCESSING')
      .eq('worker_lease', lease)
      .maybeSingle();
    if (error) return false;
    return !!data;
  }

  async downloadArchive(key) {
    const { data, error } = await this.supabase.storage.from(this.bucket).download(key);
    if (error || !data) {
      console.error(`[REPO-SCAN-QUEUE] download(${key}) failed:`, error ? error.message : 'no data');
      return null;
    }
    return Buffer.from(await data.arrayBuffer());
  }

  async deleteArchive(key) {
    if (!key) return;
    const { error } = await this.supabase.storage.from(this.bucket).remove([key]);
    if (error) throw error;
  }

  onJob(listener) {
    const channel = this.supabase
      .channel('worker_repository_scan_listener')
      .on(
        'postgres_changes',
        {
          event: 'INSERT',
          schema: 'public',
          table: this.table,
          filter: 'status=eq.PENDING',
        },
        () => listener(),
      )
      .subscribe((status) => {
        if (status === 'SUBSCRIBED') {
          console.log('[REPO-SCAN-QUEUE] Realtime connected. Listening for PENDING repository scans...');
        }
      });
    return () => {
      this.supabase.removeChannel(channel);
    };
  }

  async replayPending() {
    const { data, error } = await this.supabase
      .from(this.table)
      .select('id')
      .eq('status', 'PENDING')
      .order('created_at', { ascending: true });
    if (error) throw error;
    return (data || []).length;
  }

  // Reset PROCESSING rows whose lease expired back to PENDING.
  //
  // The RPC is the only path that does this safely: it is atomic and it leaves
  // a row alone while its lease is still live, so a slow scan is never stolen
  // from the worker that owns it. Previously this function existed in the
  // schema with no production caller, so a worker that died mid-scan left the
  // row PROCESSING forever and the user polled a scan that would never finish.
  async recoverStuck() {
    const { data, error } = await this.supabase.rpc('recover_stuck_repository_scans');
    if (error) {
      console.error('[REPO-SCAN-QUEUE] recoverStuck failed:', error.message);
      return 0;
    }
    const recovered = Number(data ?? 0);
    if (recovered > 0) {
      console.log(`[REPO-SCAN-QUEUE] recovered ${recovered} scan(s) with an expired lease -> PENDING`);
    }
    return recovered;
  }

  // Delete uploaded archives whose scan row is gone or already terminal.
  //
  // The processor only removes the object after it writes a terminal state, so
  // an archive is left behind whenever the row never reaches one: an enqueue
  // that failed after upload, a row deleted by an operator, or a worker that
  // lost its lease. Without this sweep those objects accumulate in a private
  // bucket forever.
  async reapOrphanArchives({ olderThanMinutes = 60, limit = 50 } = {}) {
    const bucket = this.supabase.storage.from(this.bucket);
    const cutoff = new Date(Date.now() - olderThanMinutes * 60_000).toISOString();

    const { data: listed, error: listErr } = await bucket.list('', { limit: 1000 });
    if (listErr) {
      console.error('[REPO-SCAN-QUEUE] reapOrphanArchives list failed:', listErr.message);
      return 0;
    }

    const stale = [];
    for (const entry of listed || []) {
      if (entry.name === '.folder') continue;
      const createdAt = (entry.metadata || {}).created_at || (entry.metadata || {}).lastModified;
      if (createdAt && String(createdAt) > cutoff) continue;
      stale.push(entry.name);
    }
    if (stale.length === 0) return 0;

    const keys = stale.slice(0, limit);
    // Keep the object when a live row still references it.
    const { data: rows, error: rowsErr } = await this.supabase
      .from(this.table)
      .select('archive_key,status')
      .in('archive_key', keys)
      .in('status', ['PENDING', 'PROCESSING']);
    if (rowsErr) {
      console.error('[REPO-SCAN-QUEUE] reapOrphanArchives lookup failed:', rowsErr.message);
      return 0;
    }
    const keep = new Set((rows || []).map((r) => r.archive_key));
    const orphans = keys.filter((k) => !keep.has(k));
    if (orphans.length === 0) return 0;

    const { error: rmErr } = await bucket.remove(orphans);
    if (rmErr) {
      console.error('[REPO-SCAN-QUEUE] reapOrphanArchives remove failed:', rmErr.message);
      return 0;
    }
    console.log(`[REPO-SCAN-QUEUE] reaped ${orphans.length} orphan archive(s)`);
    return orphans.length;
  }
}

export { RepositoryScanQueue };
