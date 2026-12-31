/**
 * Sentinel Cloud — Machine & Origin Identity Tracking
 *
 * Every request authenticated with an API token from Sentinel Suite Local
 * (CLI, Oracle, Audit, Runtime) MUST identify the calling machine via
 * `x-sentinel-machine-name` (or fallback header) and records the client IP.
 */

export type SentinelModule = 'cli' | 'oracle' | 'audit' | 'runtime' | 'cloud';

export interface MachineIdentity {
  machineName: string;
  clientIp: string;
  module: SentinelModule;
}

const MACHINE_NAME_PATTERN = /^[a-zA-Z0-9._-]{2,64}$/;
const ALLOWED_MODULES = new Set<SentinelModule>(['cli', 'oracle', 'audit', 'runtime', 'cloud']);

export function normalizeMachineName(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!MACHINE_NAME_PATTERN.test(trimmed)) return null;
  return trimmed;
}

export function extractClientIp(headers: Headers): string {
  const forwarded = headers.get('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return first;
  }
  return headers.get('x-real-ip')?.trim() || 'unknown';
}

export function extractMachineIdentity(
  headers: Headers,
  options: { requireMachineName?: boolean } = {}
): { identity: MachineIdentity | null; error?: string } {
  const rawMachine = headers.get('x-sentinel-machine-name');
  const machineName = normalizeMachineName(rawMachine);

  if (options.requireMachineName && !machineName) {
    return {
      identity: null,
      error:
        'Missing or invalid x-sentinel-machine-name header. Provide 2-64 characters matching [a-zA-Z0-9._-].',
    };
  }

  const rawModule = (headers.get('x-sentinel-module') || 'cloud').toLowerCase() as SentinelModule;
  const moduleName: SentinelModule = ALLOWED_MODULES.has(rawModule) ? rawModule : 'cloud';

  return {
    identity: {
      machineName: machineName || 'web-dashboard',
      clientIp: extractClientIp(headers),
      module: moduleName,
    },
  };
}

export interface EventHistoryFilter {
  machineName?: string;
  clientIp?: string;
  module?: SentinelModule;
  search?: string;
  fromIso?: string;
  toIso?: string;
  limit?: number;
}

export function sanitizeEventFilter(params: URLSearchParams): EventHistoryFilter {
  const rawModule = params.get('module')?.toLowerCase() as SentinelModule | undefined;
  const rawLimit = Number(params.get('limit') || '50');
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 200) : 50;

  return {
    machineName: normalizeMachineName(params.get('machine')) || undefined,
    clientIp: params.get('ip')?.trim() || undefined,
    module: rawModule && ALLOWED_MODULES.has(rawModule) ? rawModule : undefined,
    search: params.get('q')?.trim().slice(0, 120) || undefined,
    fromIso: params.get('from')?.trim() || undefined,
    toIso: params.get('to')?.trim() || undefined,
    limit,
  };
}
