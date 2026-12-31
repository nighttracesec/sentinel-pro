import { getDb } from '@/lib/local-db';
import { getAdmin, isSqlite, isSupabase } from '@/lib/db';

/**
 * Canonical mirror tier. The authoritative Supabase schema and fresh local
 * mirrors accept the three paid tiers. Unknown values fail closed to FREE.
 */
const STORED_TIERS = new Set(['FREE', 'PRO', 'PRO_QUANTUM', 'ENTERPRISE']);

/**
 * P0.6 — allowlist of real `profiles` columns (union of the SQLite mirror and the
 * Supabase authority). `getProfileField` interpolates the field name into SQL, so
 * anything outside this set must be rejected before it reaches the query.
 */
const PROFILE_FIELDS = new Set([
  'id',
  'email',
  'username',
  'tier',
  'github_id',
  'paypal_subscription_id',
  'paypal_status',
  'subscription_start',
  'subscription_end',
  'subscription_status',
  'scheduled_tier',
  'created_at',
  'updated_at',
]);

export function normalizeStoredTier(tier: string | null | undefined): 'PRO' | 'PRO_QUANTUM' | 'ENTERPRISE' | 'FREE' {
  const normalized = (tier ?? '').trim().toUpperCase().replace(/\s+/g, '_');
  if (normalized === 'QUANTUM') return 'PRO_QUANTUM';
  return STORED_TIERS.has(normalized) ? normalized as 'PRO' | 'PRO_QUANTUM' | 'ENTERPRISE' | 'FREE' : 'FREE';
}

export async function getProfileTier(userId: string): Promise<string | null> {
  if (isSupabase('profiles')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('profiles')
        .select('tier')
        .eq('id', userId)
        .maybeSingle();
      if (data?.tier) return data.tier;
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('profiles')) {
    try {
      const db = getDb();
      const row = db.prepare('SELECT tier FROM profiles WHERE id = ?').get(userId) as { tier: string } | undefined;
      if (row?.tier) return row.tier;
    } catch {
      // ignore
    }
  }
  return null;
}

export interface ProfileEntitlement {
  tier: string;
  subscriptionEnd: string | null;
  paypalSubscriptionId: string | null;
}

/**
 * Entitlement-aware tier read: tier + subscription_end + paypal_subscription_id.
 * Supabase is the authority (phase 'dual'), falling back to the local mirror
 * exactly like `getProfileTier`. Callers (plan-gate) apply the expiry rule —
 * a lapsed `subscription_end` only terminates entitlement when no PayPal
 * subscription is tracked (PayPal remains the authority for tracked profiles;
 * admin grants have `subscription_end = null` and are never expired).
 */
export async function getProfileEntitlement(userId: string): Promise<ProfileEntitlement | null> {
  if (isSupabase('profiles')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('profiles')
        .select('tier, subscription_end, paypal_subscription_id')
        .eq('id', userId)
        .maybeSingle();
      if (data?.tier) {
        return {
          tier: data.tier,
          subscriptionEnd: (data as { subscription_end?: string | null }).subscription_end ?? null,
          paypalSubscriptionId: (data as { paypal_subscription_id?: string | null }).paypal_subscription_id ?? null,
        };
      }
    } catch {
      // fall through to SQLite
    }
  }
  if (isSqlite('profiles')) {
    try {
      const db = getDb();
      const row = db.prepare('SELECT tier, subscription_end, paypal_subscription_id FROM profiles WHERE id = ?').get(userId) as
        | { tier: string; subscription_end: string | null; paypal_subscription_id: string | null }
        | undefined;
      if (row?.tier) {
        return {
          tier: row.tier,
          subscriptionEnd: row.subscription_end ?? null,
          paypalSubscriptionId: row.paypal_subscription_id ?? null,
        };
      }
    } catch {
      // ignore
    }
  }
  return null;
}

export async function getProfileField<T>(userId: string, field: string): Promise<T | null> {
  // P0.6: `field` is interpolated into SQL below. Only ever read a known
  // profiles column — never accept a caller-supplied identifier.
  if (!PROFILE_FIELDS.has(field)) return null;
  if (isSupabase('profiles')) {
    try {
      const supabase = getAdmin();
      const { data } = await supabase
        .from('profiles')
        .select(field)
        .eq('id', userId)
        .maybeSingle();
      if (data) return (data as unknown as Record<string, T>)[field];
    } catch {
      // fall through
    }
  }
  if (isSqlite('profiles')) {
    try {
      const db = getDb();
      const row = db.prepare(`SELECT ${field} FROM profiles WHERE id = ?`).get(userId) as Record<string, T> | undefined;
      if (row) return row[field];
    } catch {
      // ignore
    }
  }
  return null;
}

export async function upsertProfile(userId: string, data: Record<string, unknown>): Promise<void> {
  if (isSqlite('profiles')) {
    const db = getDb();
    const sets = Object.keys(data).map(k => `${k} = ?`).join(', ');
    const values = Object.values(data);
    db.prepare(`INSERT INTO profiles (id, ${Object.keys(data).join(', ')}, updated_at) VALUES (?${', ?'.repeat(Object.keys(data).length)}, datetime('now')) ON CONFLICT(id) DO UPDATE SET ${sets}, updated_at = datetime('now')`).run(userId, ...values);
  }
  if (isSupabase('profiles')) {
    try {
      const supabase = getAdmin();
      await supabase.from('profiles').upsert({ id: userId, ...data }).maybeSingle();
    } catch {
      // best-effort
    }
  }
}
