/**
 * Sentinel Billing Service (ADR-0011)
 *
 * The single write path for subscription lifecycle. Every tier/subscription
 * transition in the product must go through applyTransition() so that:
 *   - TierRepository  (profiles)     is mutated in exactly one place
 *   - billing_events  (append-only)  records every transition with context
 *   - AuditService    (audit_logs)   preserves the cryptographic chain
 *   - MirrorService   (local SQLite) stays consistent best-effort
 *   - AlertService    (notifier)     surfaces problems when they happen
 *
 * Public contracts: getTier(), isSubscriptionActive(), getCapabilities().
 * Internal: applyTransition() — never exported for use outside this module.
 */

import type { SupabaseClient } from '@supabase/supabase-js';
import { getSupabaseAdmin } from '@/lib/admin';
import { createAuditLog } from '@/lib/audit';
import { sendAlert } from '@/lib/notifier';
import { getDb } from '@/lib/local-db';
import { getCapabilities } from '@/utils/capabilities';
import { normalizeTier } from '@/lib/plan-gate';

export type BillingEventType =
  | 'SUB_CREATED'
  | 'SUB_ACTIVATED'
  | 'RENEWAL'
  | 'UPGRADE'
  | 'DOWNGRADE'
  | 'RECONCILIATION'
  | 'WEBHOOK'
  | 'SYNC_NOW'
  | 'ADMIN_ADJUSTMENT';

export type BillingOrigin = 'webhook' | 'cron' | 'admin' | 'manual' | 'system';

export type LedgerSeverity = 'info' | 'warning' | 'error' | 'critical';

/**
 * PayPal subscription states that still represent payment intent — a profile in
 * any of these states must never be downgraded by a reconciliation sweep.
 */
export const KEEP_STATUSES = new Set(['APPROVAL_PENDING', 'APPROVED', 'ACTIVE']);

export function isSubscriptionActive(status: string | null | undefined): boolean {
  return !!status && KEEP_STATUSES.has(status);
}

export interface ApplyTransitionInput {
  userId: string;
  event: BillingEventType;
  origin: BillingOrigin;
  fromTier: string | null;
  toTier: string | null;
  /** Human-readable motivation (admin override, reconciliation sweep, etc.) */
  reason?: string | null;
  actorUserId?: string | null;
  actorIp?: string | null;
  paypalSubscriptionId?: string | null;
  paypalStatus?: string | null;
  paypalResponseId?: string | null;
  webhookId?: string | null;
  requestId?: string | null;
  traceId?: string | null;
  metadata?: Record<string, unknown>;
  /** Mutations to profiles beyond the tier itself */
  clearPaypalSubscriptionId?: boolean;
  clearScheduledTier?: boolean;
  scheduledTier?: string | null;
  subscriptionStart?: string | null;
  subscriptionEnd?: string | null;
  /** True when the mirror must upsert (profile may not exist locally yet) */
  mirrorUpsert?: boolean;
  /** Preserve per-callsite audit semantics */
  auditAction?: string | null;
  auditResourceType?: 'BILLING' | 'PAYPAL_EVENT';
  auditResourceId?: string | null;
  alert?: { severity?: LedgerSeverity; title?: string; message?: string } | null;
}

export interface ApplyTransitionResult {
  success: boolean;
  /** Set when the tier change applied but the ledger insert failed (non-fatal). */
  error?: string;
}

/**
 * Apply one billing transition. This is the ONLY function allowed to mutate the
 * subscription state of a profile; all callers (webhook, crons, admin routes,
 * self-service routes) must funnel through it.
 *
 * `supabase` may be null in local-only mode (no Supabase env): Supabase writes
 * are skipped but the mirror and alerts still run.
 */
export async function applyTransition(
  input: ApplyTransitionInput,
  supabase?: SupabaseClient | null,
): Promise<ApplyTransitionResult> {
  const admin = supabase === undefined ? getSupabaseAdmin() : supabase;
  const now = new Date().toISOString();

  // 1. TierRepository — the single profile mutation
  const needsProfileUpdate =
    input.toTier !== null ||
    !!input.clearPaypalSubscriptionId ||
    !!input.clearScheduledTier ||
    input.scheduledTier !== undefined ||
    input.subscriptionStart !== undefined ||
    input.subscriptionEnd !== undefined ||
    input.paypalSubscriptionId != null;

  if (admin && needsProfileUpdate) {
    const update: Record<string, unknown> = { updated_at: now };
    if (input.toTier !== null) update.tier = input.toTier;
    if (input.clearPaypalSubscriptionId) update.paypal_subscription_id = null;
    else if (input.paypalSubscriptionId != null) update.paypal_subscription_id = input.paypalSubscriptionId;
    if (input.clearScheduledTier) update.scheduled_tier = null;
    else if (input.scheduledTier !== undefined) update.scheduled_tier = input.scheduledTier;
    if (input.subscriptionStart !== undefined) update.subscription_start = input.subscriptionStart;
    if (input.subscriptionEnd !== undefined) update.subscription_end = input.subscriptionEnd;

    const { error } = await admin.from('profiles').update(update).eq('id', input.userId);
    if (error) {
      console.error('[BILLING] profiles update failed:', error);
      return { success: false, error: `profiles update failed: ${error.message}` };
    }
  }

  // 2. Ledger — billing_events (append-only). Never fatal: the tier change is
  //    already applied and a failing ledger is surfaced as an error alert.
  let ledgerError: string | null = null;
  if (admin) {
    try {
      const { error } = await admin.from('billing_events').insert({
        user_id: input.userId,
        event: input.event,
        from_tier: input.fromTier,
        to_tier: input.toTier,
        origin: input.origin,
        reason: input.reason ?? null,
        actor_user_id: input.actorUserId ?? null,
        actor_ip: input.actorIp ?? null,
        paypal_subscription_id: input.paypalSubscriptionId ?? null,
        paypal_status: input.paypalStatus ?? null,
        paypal_response_id: input.paypalResponseId ?? null,
        webhook_id: input.webhookId ?? null,
        request_id: input.requestId ?? null,
        trace_id: input.traceId ?? null,
        metadata: input.metadata ?? {},
        event_version: 1,
      });
      if (error) ledgerError = error.message;
    } catch (e) {
      ledgerError = e instanceof Error ? e.message : 'ledger insert failed';
    }
  }

  // 3. AuditService — cryptographic chain
  if (admin && input.auditAction) {
    try {
      await createAuditLog(admin, {
        user_id: input.userId,
        action: input.auditAction,
        resource_type: input.auditResourceType ?? 'BILLING',
        resource_id: input.auditResourceId ?? input.userId,
        metadata: {
          ...(input.metadata ?? {}),
          from: input.fromTier,
          to: input.toTier,
          event: input.event,
          ...(input.reason ? { reason: input.reason } : {}),
        },
        ip_address: input.actorIp ?? 'system',
        user_agent: input.origin,
      });
    } catch (e) {
      console.error('[BILLING] Audit log failed:', e);
    }
  }

  // 4. MirrorService — best-effort local SQLite sync (works in local-only mode)
  //
  // ⚠️  THIS MIRROR IS AN OPERATIONAL CACHE. ⚠️
  //     DO NOT USE AS SOURCE OF TRUTH.
  //     It must never:
  //       - decide a permission
  //       - decide billing
  //       - decide ownership
  //     It only accelerates reads. The authority is always Supabase
  //     (profiles / repositories) or the GitHub token scopes. Any code that
  //     reads tier/ownership from this mirror for an authorization decision is
  //     a violation of ADR-0011.
  try {
    const db = getDb();
    if (input.mirrorUpsert && input.toTier !== null) {
      db.prepare(
        `INSERT INTO profiles (id, tier, paypal_subscription_id, subscription_start, subscription_end, updated_at)
         VALUES (?, ?, ?, ?, ?, datetime('now'))
         ON CONFLICT(id) DO UPDATE SET
           tier = excluded.tier,
           paypal_subscription_id = excluded.paypal_subscription_id,
           subscription_start = excluded.subscription_start,
           subscription_end = excluded.subscription_end,
           updated_at = excluded.updated_at`,
      ).run(
        input.userId,
        input.toTier,
        input.paypalSubscriptionId ?? null,
        input.subscriptionStart ?? now,
        input.subscriptionEnd ?? null,
      );
    } else {
      const setClauses: string[] = [];
      const values: unknown[] = [];
      if (input.toTier !== null) { setClauses.push('tier = ?'); values.push(input.toTier); }
      if (input.clearPaypalSubscriptionId) { setClauses.push('paypal_subscription_id = NULL'); }
      else if (input.paypalSubscriptionId != null) { setClauses.push('paypal_subscription_id = ?'); values.push(input.paypalSubscriptionId); }
      if (input.clearScheduledTier) { setClauses.push('scheduled_tier = NULL'); }
      else if (input.scheduledTier !== undefined) { setClauses.push('scheduled_tier = ?'); values.push(input.scheduledTier); }
      if (input.subscriptionStart !== undefined) { setClauses.push('subscription_start = ?'); values.push(input.subscriptionStart); }
      if (input.subscriptionEnd !== undefined) { setClauses.push('subscription_end = ?'); values.push(input.subscriptionEnd); }
      if (setClauses.length > 0) {
        values.push(input.userId);
        db.prepare(`UPDATE profiles SET ${setClauses.join(', ')}, updated_at = datetime('now') WHERE id = ?`).run(...values);
      }
    }
  } catch (e) {
    console.error('[BILLING] Mirror sync failed:', e);
  }

  // 5. AlertService
  if (input.alert) {
    try {
      await sendAlert({
        severity: input.alert.severity ?? 'info',
        title: input.alert.title ?? `Billing transition: ${input.event}`,
        message:
          input.alert.message ??
          `User ${input.userId.substring(0, 8)}... ${input.fromTier ?? '?'} -> ${input.toTier ?? '?'}`,
        metadata: input.metadata ?? {},
      });
    } catch (e) {
      console.error('[BILLING] Alert failed:', e);
    }
  }

  if (ledgerError) {
    console.error('[BILLING] billing_events insert failed:', ledgerError);
    await sendAlert({
      severity: 'error',
      title: 'billing_events write failed',
      message: ledgerError,
      metadata: { userId: input.userId, event: input.event },
    });
    return { success: true, error: ledgerError };
  }

  return { success: true };
}

/**
 * Public contract: current tier for a user (normalized), or null.
 */
export async function getTier(
  userId: string,
  supabase?: SupabaseClient | null,
): Promise<string | null> {
  const client = supabase === undefined ? getSupabaseAdmin() : supabase;
  if (!client) return null;
  try {
    const { data } = await client.from('profiles').select('tier').eq('id', userId).maybeSingle();
    if (!data?.tier) return null;
    return normalizeTier(data.tier);
  } catch (e) {
    console.error('[BILLING] getTier failed:', e);
    return null;
  }
}

export { getCapabilities };
