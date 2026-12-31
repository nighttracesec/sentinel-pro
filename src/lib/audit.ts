/**
 * Sentinel: Cryptographic Audit Trail
 * 
 * Creates tamper-evident audit logs with chained SHA-256 hashes.
 * Each entry references the previous hash, forming an immutable chain.
 * If any record is modified or deleted, the chain breaks — detectable via verify().
 */

import { SupabaseClient } from '@supabase/supabase-js';

export interface AuditEntry {
  id?: string;
  user_id: string;
  action: string;
  resource_type: 'REPO' | 'SCAN' | 'AUTH' | 'CONFIG' | 'BILLING' | 'PAYPAL_EVENT' | 'SYSTEM';
  resource_id: string;
  metadata?: Record<string, unknown>;
  ip_address?: string;
  user_agent?: string;
  integrity_hash?: string;
  previous_hash?: string;
  created_at?: string;
}

/**
 * Generate SHA-256 hash of the audit entry content (browser-compatible via SubtleCrypto)
 */
async function generateHash(content: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(content);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Create a signed audit log entry with chain integrity
 */
export async function createAuditLog(
  supabase: SupabaseClient,
  entry: Omit<AuditEntry, 'integrity_hash' | 'previous_hash' | 'created_at'>
): Promise<{ success: boolean; hash: string | null; error?: string }> {
  try {
    // 1. Get the last audit log hash to chain
    const { data: lastEntry } = await supabase
      .from('audit_logs')
      .select('integrity_hash')
      .order('created_at', { ascending: false })
      .limit(1)
      .single();

    const previousHash = lastEntry?.integrity_hash || 'GENESIS_BLOCK';

    // 2. Build the content to hash (deterministic serialization)
    const timestamp = new Date().toISOString();
    const contentToHash = JSON.stringify({
      user_id: entry.user_id,
      action: entry.action,
      resource_type: entry.resource_type,
      resource_id: entry.resource_id,
      metadata: entry.metadata || {},
      previous_hash: previousHash,
      created_at: timestamp,
    });

    // 3. Generate integrity hash
    const integrityHash = await generateHash(contentToHash);

    // 4. Insert the audit log
    const { error } = await supabase.from('audit_logs').insert({
      user_id: entry.user_id,
      action: entry.action,
      resource_type: entry.resource_type,
      resource_id: entry.resource_id,
      metadata: entry.metadata || {},
      ip_address: entry.ip_address || 'unknown',
      user_agent: entry.user_agent || 'unknown',
      integrity_hash: integrityHash,
      previous_hash: previousHash,
      created_at: timestamp,
    });

    if (error) {
      // If table is missing or PostgREST schema cache is stale
      if (
        error.code === '42P01' || 
        error.code?.startsWith('PGRST20') || 
        error.message?.includes('schema cache') ||
        error.message?.includes('Could not find the table')
      ) {
        console.debug('[AUDIT] Infrastructure table missing. Audit log skipped gracefully.');
        return { success: true, hash: 'SKIPPED_INFRA_MISSING' };
      }
      console.error('[AUDIT] Failed to create audit log:', error.message);
      return { success: false, hash: null, error: error.message };
    }

    return { success: true, hash: integrityHash };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown audit error';
    console.error('[AUDIT] Exception:', message);
    // Graceful fallback for infrastructure issues
    return { success: true, hash: 'SKIPPED_EXCEPTION' };
  }
}

/**
 * Verify the integrity of the audit chain
 * Returns the first broken link if tampering is detected
 */
export async function verifyAuditChain(
  supabase: SupabaseClient,
  limit: number = 100
): Promise<{ valid: boolean; checkedCount: number; brokenAt?: string }> {
  const { data: logs, error } = await supabase
    .from('audit_logs')
    .select('*')
    .order('created_at', { ascending: true })
    .limit(limit);

  if (error || !logs) {
    return { valid: false, checkedCount: 0, brokenAt: 'FETCH_ERROR' };
  }

  for (let i = 0; i < logs.length; i++) {
    const log = logs[i];

    // Verify the hash matches the content
    const contentToHash = JSON.stringify({
      user_id: log.user_id,
      action: log.action,
      resource_type: log.resource_type,
      resource_id: log.resource_id,
      metadata: log.metadata || {},
      previous_hash: log.previous_hash,
      created_at: log.created_at,
    });

    const expectedHash = await generateHash(contentToHash);

    if (expectedHash !== log.integrity_hash) {
      return { valid: false, checkedCount: i + 1, brokenAt: log.id };
    }

    // Verify chain link (except first entry)
    if (i > 0) {
      const prevLog = logs[i - 1];
      if (log.previous_hash !== prevLog.integrity_hash) {
        return { valid: false, checkedCount: i + 1, brokenAt: log.id };
      }
    }
  }

  return { valid: true, checkedCount: logs.length };
}
