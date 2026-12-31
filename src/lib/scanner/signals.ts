/**
 * Sentinel: Shared behavioral-signal taxonomy + package identity shape (N3.2)
 *
 * The closed signal vocabulary below is SHARED across Cloud / CLI / Oracle.
 * Each product maps its LOCAL finding vocabulary onto these normalized strings
 * so the Cloud evidence pool can correlate findings across heterogeneous
 * clients. The values are exact contract — do not rename them here without a
 * coordinated cross-product release.
 *
 * The optional `identity` object keys a contribution to a DEPENDENCY
 * (ecosystem/package@version) instead of only an opaque content hash, letting
 * the pool be indexed by dependency for cross-client correlation. Identity
 * fields are package metadata (safe to store); the manifest text is still never
 * stored.
 */

import crypto from 'crypto';

/** Closed signal taxonomy — embed EXACTLY. */
export const SIGNAL_TYPES = [
  'install_script',
  'network',
  'credential_access',
  'child_process',
  'runtime_execution',
  'obfuscation',
  'encoded_payload',
  'filesystem',
  'binary',
  'download',
  'config_tampering',
  'suspicious_url',
] as const;

export type SignalType = (typeof SIGNAL_TYPES)[number];

/** Fast membership check over the closed taxonomy. */
export const SIGNAL_TYPES_SET: ReadonlySet<string> = new Set<string>(SIGNAL_TYPES);

export const MAX_SIGNALS = 32;
export const MAX_ECOSYSTEM_LENGTH = 32;
export const MAX_PACKAGE_LENGTH = 128;
export const MAX_VERSION_LENGTH = 128;
export const MAX_PACKAGE_HASH_LENGTH = 128;

/** ecosystem: trimmed, lowercased, restricted charset. */
export const ECOSYSTEM_PATTERN = /^[a-z0-9._-]+$/;

const CONTROL_CHAR_PATTERN = /[\u0000-\u001f\u007f]/;

/** Reject control chars in any signal/identity value (secrets guard). */
export function hasControlChars(value: string): boolean {
  return CONTROL_CHAR_PATTERN.test(value);
}

export interface ContributionIdentity {
  /** Trimmed, lowercased, ≤32 chars of [a-z0-9._-]. Required. */
  ecosystem: string;
  /** Trimmed, ≤128 chars. Required. */
  package: string;
  /** Trimmed, ≤128 chars. Optional. */
  version?: string;
  /** Opaque ≤128-char content hash. Optional. */
  packageHash?: string;
}

/** Identity with the derived pool keys (dependency index). */
export interface ResolvedPackageIdentity extends ContributionIdentity {
  /** `ecosystem/package@version` (version or 'ANY'). */
  packageIdentity: string;
  /** sha256 hex of `packageIdentity`. */
  packageIdentityHash: string;
}

/**
 * Derive the canonical dependency keys for a validated identity.
 * `version` missing/empty maps to 'ANY' so unversioned reports still index.
 */
export function derivePackageIdentity(identity: ContributionIdentity): ResolvedPackageIdentity {
  const version = identity.version && identity.version.length > 0 ? identity.version : 'ANY';
  const packageIdentity = `${identity.ecosystem}/${identity.package}@${version}`;
  return {
    ...identity,
    packageIdentity,
    packageIdentityHash: crypto.createHash('sha256').update(packageIdentity, 'utf8').digest('hex'),
  };
}

/** Canonical (deduped, sorted) signals array for storage. Idempotent. */
export function canonicalSignals(signals?: string[]): string[] {
  if (!Array.isArray(signals)) return [];
  return [...new Set(signals)].sort();
}
