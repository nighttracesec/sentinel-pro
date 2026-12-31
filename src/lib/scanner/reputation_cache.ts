/**
 * Sentinel: Dependency Reputation Cache
 *
 * Local SQLite cache (with in-memory fallback) for registry manifest
 * intelligence results. Mirrors the `scan_cache` precedent: an operational
 * cache that never decides — it only avoids re-querying the npm registry for
 * packages already analyzed at a given version.
 *
 * Cache keys are exact versions (`name@version`). npm does not allow
 * republishing different content under the same version, so a cached analysis
 * stays valid; range specifiers are deliberately NOT used as keys so a newly
 * published version is never served stale analysis.
 */

import crypto from 'crypto';
import { getDb } from '@/lib/local-db';
import type { RegistryManifestAlert, RegistryManifestDeltaAlert } from './registry_manifest';

export interface CachedPackageReputation {
  name: string;
  version: string;
  manifestHash: string;
  alerts: RegistryManifestAlert[];
  deltas: RegistryManifestDeltaAlert[];
  previousVersion: string | null;
  checkedAt: string;
}

interface MemoryEntry {
  entry: CachedPackageReputation;
  storedAt: number;
}

const memoryCache = new Map<string, MemoryEntry>();
const MEMORY_TTL_MS = 60 * 60 * 1000;

function cacheKey(name: string, version: string): string {
  return `${name}@${version}`;
}

export function isExactVersion(spec: string): boolean {
  return /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(spec.trim());
}

/**
 * Drop all cached reputation entries (memory + SQLite). Used by tests for
 * hermetic runs and available as an operational reset.
 */
export function clearReputationCache(): void {
  memoryCache.clear();
  try {
    getDb().prepare('DELETE FROM package_reputation').run();
  } catch {
    // best-effort
  }
}

export function reputationManifestHash(alerts: RegistryManifestAlert[], deltas: RegistryManifestDeltaAlert[]): string {
  return crypto.createHash('sha256').update(JSON.stringify({ alerts, deltas })).digest('hex').slice(0, 24);
}

export function getCachedPackageReputation(
  name: string,
  version: string,
): CachedPackageReputation | null {
  if (!isExactVersion(version)) return null;
  const key = cacheKey(name, version);

  const mem = memoryCache.get(key);
  if (mem && Date.now() - mem.storedAt < MEMORY_TTL_MS) return mem.entry;
  if (mem) memoryCache.delete(key);

  try {
    const row = getDb().prepare(
      `SELECT package_name, version, manifest_hash, alerts_json, deltas_json, previous_version, checked_at
         FROM package_reputation
        WHERE package_name = ? AND version = ?`,
    ).get(name, version) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      name,
      version: String(row.version),
      manifestHash: String(row.manifest_hash),
      alerts: JSON.parse(String(row.alerts_json)) as RegistryManifestAlert[],
      deltas: JSON.parse(String(row.deltas_json)) as RegistryManifestDeltaAlert[],
      previousVersion: row.previous_version ? String(row.previous_version) : null,
      checkedAt: String(row.checked_at),
    };
  } catch {
    return null;
  }
}

export function storePackageReputation(entry: CachedPackageReputation): void {
  const key = cacheKey(entry.name, entry.version);
  memoryCache.set(key, { entry, storedAt: Date.now() });
  if (memoryCache.size > 500) {
    // Evict oldest beyond 500 entries
    const oldest = [...memoryCache.entries()].sort((a, b) => a[1].storedAt - b[1].storedAt);
    for (const [k] of oldest.slice(0, memoryCache.size - 500)) memoryCache.delete(k);
  }

  try {
    getDb().prepare(
      `INSERT INTO package_reputation (package_name, version, manifest_hash, alerts_json, deltas_json, previous_version, checked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(package_name, version) DO UPDATE SET
         manifest_hash = excluded.manifest_hash,
         alerts_json = excluded.alerts_json,
         deltas_json = excluded.deltas_json,
         previous_version = excluded.previous_version,
         checked_at = excluded.checked_at`,
    ).run(
      entry.name,
      entry.version,
      entry.manifestHash,
      JSON.stringify(entry.alerts),
      JSON.stringify(entry.deltas),
      entry.previousVersion,
      entry.checkedAt,
    );
  } catch {
    // Cache is best-effort — never fail a scan over a cache write.
  }
}
