import crypto from 'crypto';
import { createClient } from '@supabase/supabase-js';

export const ADMIN_EMAIL = process.env.ADMIN_EMAIL;
export const ADMIN_USER_ID = process.env.ADMIN_USER_ID;

// Warn at module load time if ADMIN_EMAIL is not set
if (process.env.NODE_ENV !== 'development' && !ADMIN_EMAIL) {
  console.warn('[ADMIN] ADMIN_EMAIL not set — admin panel will be inaccessible. Set this env var to enable admin access.');
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    // Still do a comparison to prevent length-based timing leaks
    crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b.padEnd(a.length, '\0')));
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export function isAdminEmail(email: string | null | undefined): boolean {
  if (!email || !ADMIN_EMAIL) return false;
  return constantTimeEqual(email.toLowerCase(), ADMIN_EMAIL.toLowerCase());
}

export function isAdminUser(userId: string | null | undefined): boolean {
  if (!userId || !ADMIN_USER_ID) return false;
  return userId === ADMIN_USER_ID;
}

export function isAdmin(email: string | null | undefined, userId: string | null | undefined, _confirmedAt?: string | null | undefined): boolean {
  return isAdminEmail(email) || isAdminUser(userId);
}

export function getSupabaseAdmin() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!url || !key) throw new Error('Missing Supabase admin credentials');
  return createClient(url, key);
}
