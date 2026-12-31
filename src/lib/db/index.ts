import { getSupabaseAdmin } from '@/lib/admin';
import { getDb, randomId as sqliteRandomId } from '@/lib/local-db';
import { createHash } from 'crypto';
import type { SupabaseClient } from '@supabase/supabase-js';

export type Phase = 'sqlite' | 'dual' | 'supabase';

export const MIGRATION_PHASE: Record<string, Phase> = {
  profiles: 'dual',
  daily_scan_logs: 'dual',
  usage_logs: 'dual',
  repositories: 'dual',
  scan_jobs: 'dual',
  scan_cache: 'dual',
  finding_feedback: 'sqlite',
  shared_access: 'sqlite',
  shared_access_logs: 'sqlite',
  audit_logs: 'supabase',
  scan_runs: 'sqlite',
  scan_findings: 'sqlite',
  pr_outcomes: 'sqlite',
};

export interface DualWriteMetrics {
  table: string;
  sqliteWritesOk: number;
  sqliteWritesFail: number;
  supabaseWritesOk: number;
  supabaseWritesFail: number;
  sqliteReadsOk: number;
  supabaseReadsOk: number;
  lastDriftCheck: string | null;
  driftFound: boolean;
}

const metrics: Record<string, DualWriteMetrics> = {};

function getMetrics(table: string): DualWriteMetrics {
  if (!metrics[table]) {
    metrics[table] = {
      table,
      sqliteWritesOk: 0,
      sqliteWritesFail: 0,
      supabaseWritesOk: 0,
      supabaseWritesFail: 0,
      sqliteReadsOk: 0,
      supabaseReadsOk: 0,
      lastDriftCheck: null,
      driftFound: false,
    };
  }
  return metrics[table];
}

export function getDualWriteMetrics(): Record<string, DualWriteMetrics> {
  return { ...metrics };
}

export function resetMetrics(): void {
  for (const key of Object.keys(metrics)) {
    delete metrics[key];
  }
}

export function isSqlite(table: string): boolean {
  if (process.env.VERCEL === '1' || Boolean(process.env.VERCEL) || Boolean(process.env.VERCEL_ENV)) {
    return false;
  }
  const phase = MIGRATION_PHASE[table];
  return phase === 'sqlite' || phase === 'dual';
}

export function isSupabase(table: string): boolean {
  if (process.env.VERCEL === '1' || Boolean(process.env.VERCEL) || Boolean(process.env.VERCEL_ENV)) {
    return true;
  }
  const phase = MIGRATION_PHASE[table];
  return phase === 'supabase' || phase === 'dual';
}

export function setPhase(table: string, phase: Phase): void {
  MIGRATION_PHASE[table] = phase;
}

export function getPhase(table: string): Phase {
  return MIGRATION_PHASE[table] || 'sqlite';
}

let _supabaseAdmin: SupabaseClient | null = null;

export function getAdmin(): SupabaseClient {
  if (!_supabaseAdmin) {
    _supabaseAdmin = getSupabaseAdmin();
  }
  return _supabaseAdmin;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FIXED_NAMESPACE = 'sentinel.cloud.flip1.local-id';

export function randomId(): string {
  return sqliteRandomId();
}

export function localIdToUuid(localId: string | number): string {
  const s = String(localId);
  if (UUID_RE.test(s)) return s.toLowerCase();
  const digest = createHash('sha1').update(FIXED_NAMESPACE + s).digest();
  digest[6] = (digest[6] & 0x0f) | 0x50;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  const hex = digest.subarray(0, 16).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export function toSupabaseBool(val: number | boolean | undefined): boolean {
  if (val === undefined || val === null) return false;
  if (typeof val === 'boolean') return val;
  return val !== 0;
}

export function fromSupabaseBool(val: boolean | undefined): number {
  return val ? 1 : 0;
}

export function toSupabaseJson(val: string | Record<string, unknown> | null | undefined): Record<string, unknown> | null {
  if (!val) return null;
  if (typeof val === 'object') return val as Record<string, unknown>;
  try { return JSON.parse(val); } catch { return null; }
}

export function fromSupabaseJson(val: Record<string, unknown> | string | null | undefined): string {
  if (!val) return '{}';
  if (typeof val === 'string') return val;
  return JSON.stringify(val);
}

export function nowISO(): string {
  return new Date().toISOString();
}

export function currentMonth(): string {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

export function todayISO(): string {
  return new Date().toISOString().slice(0, 10);
}

export function recordSqliteWrite(table: string, ok: boolean): void {
  const m = getMetrics(table);
  if (ok) m.sqliteWritesOk++; else m.sqliteWritesFail++;
}

export function recordSupabaseWrite(table: string, ok: boolean): void {
  const m = getMetrics(table);
  if (ok) m.supabaseWritesOk++; else m.supabaseWritesFail++;
}

export function recordSqliteRead(table: string): void {
  const m = getMetrics(table);
  m.sqliteReadsOk++;
}

export function recordSupabaseRead(table: string): void {
  const m = getMetrics(table);
  m.supabaseReadsOk++;
}
