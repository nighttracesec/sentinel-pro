import type { SupabaseClient } from '@supabase/supabase-js';

/**
 * Idempotency ledger for PayPal webhook deliveries.
 *
 * The claim is atomic (RPC, no TOCTOU): the first delivery that inserts the row
 * owns the event; duplicates either return early (COMPLETED / IN_FLIGHT) or are
 * handed the event for reprocessing when the previous delivery failed (FAILED).
 * A delivery must always finish with finishWebhookEvent() so retries are never
 * swallowed and completed events are never applied twice.
 */
export type WebhookClaimResult = 'CLAIMED' | 'COMPLETED' | 'IN_FLIGHT';

export interface WebhookClaim {
  result: WebhookClaimResult;
  error?: string;
}

export async function claimWebhookEvent(
  admin: SupabaseClient,
  eventId: string,
  eventType: string,
): Promise<WebhookClaim> {
  try {
    const { data, error } = await admin.rpc('claim_webhook_event', {
      p_event_id: eventId,
      p_event_type: eventType,
    });
    if (error) return { result: 'IN_FLIGHT', error: error.message };
    if (data === 'CLAIMED' || data === 'COMPLETED' || data === 'IN_FLIGHT') {
      return { result: data };
    }
    return { result: 'IN_FLIGHT', error: `unexpected claim result: ${String(data)}` };
  } catch (e) {
    return { result: 'IN_FLIGHT', error: e instanceof Error ? e.message : 'claim failed' };
  }
}

export async function finishWebhookEvent(
  admin: SupabaseClient,
  eventId: string,
  success: boolean,
): Promise<void> {
  try {
    await admin.rpc('finish_webhook_event', {
      p_event_id: eventId,
      p_success: success,
    });
  } catch {
    // best-effort; a missing completion marker is reclaimed by the stale-lease
    // recovery in claim_webhook_event, so a later retry still reprocesses
  }
}

/**
 * Reclaim webhook events stuck in PROCESSING (a delivery crashed between claim
 * and finish before the lease expired). Marks them FAILED so the next PayPal
 * re-delivery takes them over. Best-effort; called by the hourly downgrades cron.
 * Returns the number of events recovered (0 when unavailable or none stuck).
 */
export async function recoverStuckWebhookEvents(
  admin: SupabaseClient,
): Promise<number> {
  try {
    const { data, error } = await admin.rpc('recover_stuck_webhook_events', {
      p_stale_seconds: 300,
    });
    if (error) return 0;
    return typeof data === 'number' ? data : 0;
  } catch {
    return 0;
  }
}
