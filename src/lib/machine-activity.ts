import type { SupabaseClient } from '@supabase/supabase-js';
import {
  extractClientIp,
  extractMachineIdentity,
  normalizeMachineName,
  type MachineIdentity,
  type SentinelModule,
} from '@/lib/machine-tracking';
import { getSupabaseAdmin } from '@/lib/admin';
import { currentMonth, isSqlite, isSupabase } from '@/lib/db';

const ALLOWED_MODULES = new Set<SentinelModule>(['cli', 'oracle', 'audit', 'runtime', 'cloud']);

export const MACHINE_ACTIVITY_TABLE = 'machine_activity_events';

export function isMissingSchemaError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const e = error as { code?: unknown; message?: unknown };
  const code = String(e.code ?? '').toUpperCase();
  const message = String(e.message ?? '').toLowerCase();
  if (code === '42703' || code === '42P01' || code === 'PGRST204' || code === 'PGRST205') return true;
  return (
    message.includes('does not exist') ||
    message.includes('could not find the') ||
    message.includes('schema cache') ||
    (message.includes('column') && message.includes('unknown'))
  );
}

export function resolveRequestMachine(
  headers: Headers,
  body?: Record<string, unknown> | null
): MachineIdentity {
  const { identity } = extractMachineIdentity(headers);
  const base: MachineIdentity = identity ?? {
    machineName: 'web-dashboard',
    clientIp: extractClientIp(headers),
    module: 'cloud',
  };

  const headerModule = headers.get('x-sentinel-module');
  let resolvedModule: SentinelModule = base.module;
  if (!headerModule && typeof body?.module === 'string') {
    const candidate = body.module.trim().toLowerCase() as SentinelModule;
    if (ALLOWED_MODULES.has(candidate)) resolvedModule = candidate;
  }

  let resolvedMachine = base.machineName;
  if (!headers.get('x-sentinel-machine-name') && typeof body?.machine_name === 'string') {
    const candidate = normalizeMachineName(body.machine_name);
    if (candidate) resolvedMachine = candidate;
  }

  const cleanIp = String(base.clientIp || 'unknown')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, '')
    .trim()
    .slice(0, 64) || 'unknown';

  return { machineName: resolvedMachine, clientIp: cleanIp, module: resolvedModule };
}

export interface RecordMachineActivityInput {
  userId: string;
  machine: MachineIdentity;
  eventType: string;
  groupId?: string | null;
  resource?: string | null;
  metadata?: Record<string, unknown>;
  apiCalls?: number;
}

export interface RecordMachineActivityOptions {
  client?: SupabaseClient;
  forceRemote?: boolean;
}

let localSchemaReady = false;

async function getLocalDbWithSchema() {
  const { getDb } = await import('@/lib/local-db');
  const db = getDb();
  if (localSchemaReady) return db;
  try { db.exec("ALTER TABLE usage_logs ADD COLUMN machine_name TEXT DEFAULT 'unknown-machine'"); } catch { /* already present */ }
  try { db.exec("ALTER TABLE usage_logs ADD COLUMN client_ip TEXT"); } catch { /* already present */ }
  try { db.exec("ALTER TABLE usage_logs ADD COLUMN module TEXT DEFAULT 'cloud'"); } catch { /* already present */ }
  db.exec(`
    CREATE TABLE IF NOT EXISTS machine_activity_events (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      group_id TEXT,
      machine_name TEXT NOT NULL,
      client_ip TEXT,
      module TEXT NOT NULL DEFAULT 'cloud',
      event_type TEXT NOT NULL DEFAULT 'api',
      resource TEXT,
      api_calls INTEGER NOT NULL DEFAULT 1,
      metadata TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_machine_activity_events_user_created ON machine_activity_events(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_machine_activity_events_group_created ON machine_activity_events(group_id, created_at DESC);
  `);
  localSchemaReady = true;
  return db;
}

function sanitizeMetadata(metadata: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!metadata || typeof metadata !== 'object') return {};
  try {
    const json = JSON.stringify(metadata);
    if (json.length > 4096) return { truncated: true };
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return {};
  }
}

export async function recordMachineActivity(
  input: RecordMachineActivityInput,
  options: RecordMachineActivityOptions = {}
): Promise<{ recorded: boolean; backend: 'supabase' | 'sqlite' | 'none' }> {
  const userId = typeof input.userId === 'string' ? input.userId.trim() : '';
  if (!userId || !input.machine) return { recorded: false, backend: 'none' };

  const eventType = (input.eventType || 'api').slice(0, 80);
  const resource = input.resource ? String(input.resource).slice(0, 255) : null;
  const metadata = sanitizeMetadata(input.metadata);
  const apiCalls = typeof input.apiCalls === 'number' && Number.isFinite(input.apiCalls) && input.apiCalls > 0
    ? Math.floor(input.apiCalls)
    : 1;
  const groupId = input.groupId || null;

  let remoteRecorded = false;
  const wantRemote = Boolean(options.client || options.forceRemote || isSupabase('usage_logs'));
  if (wantRemote) {
    try {
      const db = options.client ?? getSupabaseAdmin();
      const insertResult = await db.from(MACHINE_ACTIVITY_TABLE).insert({
        user_id: userId,
        group_id: groupId,
        machine_name: input.machine.machineName,
        client_ip: input.machine.clientIp,
        module: input.machine.module,
        event_type: eventType,
        resource,
        api_calls: apiCalls,
        metadata,
      });
      remoteRecorded = !insertResult?.error;
    } catch {
      remoteRecorded = false;
    }

    try {
      const db = options.client ?? getSupabaseAdmin();
      const builder = db.from('usage_logs').update({
        machine_name: input.machine.machineName,
        client_ip: input.machine.clientIp,
        module: input.machine.module,
      }) as unknown as { eq?: (c: string, v: string) => { eq?: (c: string, v: string) => Promise<unknown> } };
      const byUser = typeof builder?.eq === 'function' ? builder.eq('user_id', userId) : null;
      if (byUser && typeof byUser.eq === 'function') {
        await Promise.resolve(byUser.eq('month', currentMonth())).catch(() => {});
      }
    } catch {
      // Last-known usage_logs columns are best-effort and optional pre-migration.
    }
  }

  let localRecorded = false;
  if (!options.client && !options.forceRemote && (isSqlite('usage_logs') || !remoteRecorded)) {
    try {
      const db = await getLocalDbWithSchema();
      const id = `ma_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 12)}`;
      const createdAt = new Date().toISOString();
      db.prepare(
        `INSERT INTO machine_activity_events (id, user_id, group_id, machine_name, client_ip, module, event_type, resource, api_calls, metadata, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        id,
        userId,
        groupId,
        input.machine.machineName,
        input.machine.clientIp,
        input.machine.module,
        eventType,
        resource,
        apiCalls,
        JSON.stringify(metadata),
        createdAt
      );
      localRecorded = true;
    } catch {
      localRecorded = false;
    }
  }

  if (remoteRecorded) return { recorded: true, backend: 'supabase' };
  if (localRecorded) return { recorded: true, backend: 'sqlite' };
  return { recorded: false, backend: 'none' };
}
