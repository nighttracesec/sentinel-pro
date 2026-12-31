/* eslint-disable @typescript-eslint/no-explicit-any */
/**
 * P0-C regression — untrusted evidence cannot become globally usable.
 *
 * The registry-manifest analysis path (pr_scanner_service, reachable from an
 * unauthenticated fork-PR via webhook→worker) mints records from attacker-
 * publishable manifests. Those records must be UNVERIFIED: neither replayed to
 * other consumers (isContentIntelHit requires verified) nor globally usable
 * (queryContentIntel `usable` requires verified). Verification is reserved for
 * the corroboration path (≥ MIN_CORROBORATION) or explicit admin/abuse feeds.
 *
 * Invariants:
 *   - first analysis of attacker bytes → verified:false, single observation.
 *   - a second, unrelated consumer re-analyzes (cached:false) — never served the
 *     attacker-influenced verdict; it only accumulates a 2nd, still-unverified obs.
 *
 * Regression of exploit-probe P0-C (formerly exploit_probe_p0c_verified_usable_chain).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import { PRScannerService } from '../../core/engine/pr_scanner_service';
import { clearReputationCache } from '../../lib/scanner/reputation_cache';
import {
  deriveContentId,
  lookupContentIntel,
  clearContentIntelCache,
} from '../../lib/scanner/content_intel';
import { clearContentIntelTelemetry } from '../../lib/scanner/content_intel_telemetry';

const KEY_HEX = 'b'.repeat(64);

function sriFromText(text: string): string {
  return `sha512-${crypto.createHash('sha512').update(text).digest('base64')}`;
}

const SRI_ATTACK = sriFromText('attacker-published-bytes-that-look-clean');

describe('P0-C regression: single observation is never globally usable', () => {
  const registryDocs = new Map<string, any>();
  let fetchCount = 0;
  let fetchMock: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', KEY_HEX);
    clearContentIntelCache();
    clearReputationCache();
    clearContentIntelTelemetry();
    fetchCount = 0;

    registryDocs.set('attacker-dep', {
      name: 'attacker-dep',
      'dist-tags': { latest: '2.0.0' },
      time: { '2.0.0': '2026-08-06T00:00:00.000Z' },
      versions: {
        '2.0.0': {
          name: 'attacker-dep', version: '2.0.0',
          scripts: { test: 'jest' },
          dist: { integrity: SRI_ATTACK, unpackedSize: 50 * 1024 },
        },
      },
    });

    registryDocs.set('victim-dep', {
      name: 'victim-dep',
      'dist-tags': { latest: '1.0.0' },
      time: { '1.0.0': '2026-08-07T00:00:00.000Z' },
      versions: {
        '1.0.0': {
          name: 'victim-dep', version: '1.0.0',
          scripts: { test: 'jest' },
          dist: { integrity: SRI_ATTACK, unpackedSize: 50 * 1024 },
        },
      },
    });

    fetchMock = vi.fn(async (input: any) => {
      fetchCount += 1;
      const url = String(input);
      if (url.startsWith('https://registry.npmjs.org/')) {
        const name = decodeURIComponent(url.replace('https://registry.npmjs.org/', ''));
        const doc = registryDocs.get(name);
        if (!doc) return { ok: false, status: 404, json: async () => ({}) } as any;
        return { ok: true, status: 200, json: async () => doc } as any;
      }
      return { ok: true, status: 200, text: async () => '' } as any;
    });
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    clearContentIntelCache();
    clearReputationCache();
    clearContentIntelTelemetry();
  });

  it('the fork-PR analysis path mints verified:false from a single attacker-controlled manifest', async () => {
    const first = await PRScannerService.inspectRegistryDependencyWithCache('attacker-dep', '2.0.0', null, 'attacker/org');
    expect(first.cached).toBe(false);

    const rec = lookupContentIntel(deriveContentId(SRI_ATTACK)!);
    expect(rec).not.toBeNull();
    expect(rec!.verified).toBe(false);
    expect(rec!.evidenceHistory).toHaveLength(1);
  });

  it('an unrelated victim consumer is NOT served the attacker verdict — it re-analyzes', async () => {
    const first = await PRScannerService.inspectRegistryDependencyWithCache('attacker-dep', '2.0.0', null, 'attacker/org');
    const fetchesAfterFirst = fetchCount;

    const mirror = await PRScannerService.inspectRegistryDependencyWithCache('victim-dep', '1.0.0', null, 'victim/org');
    expect(mirror.cached).toBe(false);
    expect(mirror.alerts).toEqual(first.alerts);
    expect(fetchCount).toBe(fetchesAfterFirst + 1);

    const recAfter = lookupContentIntel(deriveContentId(SRI_ATTACK)!)!;
    expect(recAfter.verified).toBe(false);
    expect(recAfter.evidenceHistory).toHaveLength(2);
  });
});
