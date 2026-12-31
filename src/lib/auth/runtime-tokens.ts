import crypto from 'crypto';
import { getSupabaseAdmin } from '@/lib/admin';

export const RUNTIME_TOKEN_PREFIX = 'snt_rt_';

export interface RuntimeHostRecord {
  id: string;
  organization_id: string;
  host_id: string;
  device_name: string;
  token_hash: string;
  environment: 'production' | 'staging' | 'development' | 'ai_runner';
  platform_os: string;
  kernel_version: string | null;
  tetragon_version: string | null;
  runtime_version: string | null;
  status: 'HEALTHY' | 'DEGRADED' | 'DISCONNECTED' | 'CONTAINED';
  active_incidents_count: number;
  loss_events_count: number;
  enrolled_at: string;
  last_heartbeat_at: string;
  revoked_at: string | null;
}

export interface EnrollHostInput {
  organizationId: string;
  deviceName: string;
  hostId: string;
  environment?: 'production' | 'staging' | 'development' | 'ai_runner';
  platformOs?: string;
  kernelVersion?: string;
  tetragonVersion?: string;
  runtimeVersion?: string;
}

export interface EnrollHostResult {
  token: string;
  host: RuntimeHostRecord;
}

export function hashRuntimeToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function isRuntimeTokenFormat(rawToken: string): boolean {
  return typeof rawToken === 'string' && rawToken.startsWith(RUNTIME_TOKEN_PREFIX) && rawToken.length >= 40;
}

/**
 * Generate a cryptographically secure host enrollment token.
 * Token prefix: 'snt_rt_'
 * Only the SHA-256 hash is persisted; raw token is returned exactly once.
 */
export async function enrollRuntimeHost(input: EnrollHostInput): Promise<EnrollHostResult> {
  if (!input.organizationId || !input.deviceName || !input.hostId) {
    throw new Error('organizationId, deviceName, and hostId are required');
  }

  // Generate 32 cryptographically random bytes -> 43 base64url characters
  const entropy = crypto.randomBytes(32).toString('base64url');
  const token = `${RUNTIME_TOKEN_PREFIX}${entropy}`;
  const tokenHash = hashRuntimeToken(token);

  const supabase = getSupabaseAdmin();

  // Check if host already exists for this org; if so, revoke/update or fail
  const { data: existing } = await supabase
    .from('runtime_hosts')
    .select('id')
    .eq('organization_id', input.organizationId)
    .eq('host_id', input.hostId)
    .single();

  if (existing) {
    const { data: updated, error } = await supabase
      .from('runtime_hosts')
      .update({
        device_name: input.deviceName,
        token_hash: tokenHash,
        environment: input.environment || 'production',
        platform_os: input.platformOs || 'Linux',
        kernel_version: input.kernelVersion || null,
        tetragon_version: input.tetragonVersion || null,
        runtime_version: input.runtimeVersion || null,
        status: 'HEALTHY',
        revoked_at: null,
        last_heartbeat_at: new Date().toISOString(),
      })
      .eq('id', existing.id)
      .select()
      .single();

    if (error || !updated) {
      throw new Error(`Failed to update host enrollment: ${error?.message || 'unknown error'}`);
    }

    return { token, host: updated as RuntimeHostRecord };
  }

  const { data: inserted, error } = await supabase
    .from('runtime_hosts')
    .insert({
      organization_id: input.organizationId,
      host_id: input.hostId,
      device_name: input.deviceName,
      token_hash: tokenHash,
      environment: input.environment || 'production',
      platform_os: input.platformOs || 'Linux',
      kernel_version: input.kernelVersion || null,
      tetragon_version: input.tetragonVersion || null,
      runtime_version: input.runtimeVersion || null,
      status: 'HEALTHY',
    })
    .select()
    .single();

  if (error || !inserted) {
    throw new Error(`Failed to insert runtime host: ${error?.message || 'unknown error'}`);
  }

  return { token, host: inserted as RuntimeHostRecord };
}

/**
 * Verify a bearer token presented by a Sentinel Runtime agent.
 * Fails fast if the token does not have the 'snt_rt_' prefix.
 */
export async function verifyRuntimeToken(rawToken: string): Promise<RuntimeHostRecord | null> {
  if (!isRuntimeTokenFormat(rawToken)) {
    return null;
  }

  const tokenHash = hashRuntimeToken(rawToken);
  const supabase = getSupabaseAdmin();

  const { data: host, error } = await supabase
    .from('runtime_hosts')
    .select('*')
    .eq('token_hash', tokenHash)
    .is('revoked_at', null)
    .single();

  if (error || !host) {
    return null;
  }

  return host as RuntimeHostRecord;
}

/**
 * Revoke a host token by setting revoked_at timestamp.
 */
export async function revokeRuntimeHost(id: string, organizationId?: string): Promise<boolean> {
  const supabase = getSupabaseAdmin();
  let query = supabase
    .from('runtime_hosts')
    .update({ revoked_at: new Date().toISOString(), status: 'DISCONNECTED' })
    .eq('id', id);

  if (organizationId) {
    query = query.eq('organization_id', organizationId);
  }

  const { error } = await query;
  return !error;
}
