/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import {
  recordContentIntel,
  revokeContentIntel,
  deriveContentId,
  lookupContentIntel,
  clearContentIntelCache,
  CONTENT_INTEL_SCANNER_VERSION,
  type ContentIntelEvidence,
} from '../../lib/scanner/content_intel';
import { queryContentIntel } from '../../lib/scanner/content_intel_query';

const KEY_HEX = 'a'.repeat(64);
const DAY = 24 * 60 * 60 * 1000;

function sriFromText(text: string): string {
  return `sha512-${crypto.createHash('sha512').update(text).digest('base64')}`;
}

function evidence(overrides: Partial<ContentIntelEvidence> = {}): ContentIntelEvidence {
  return { risk: 'low', manifestHash: 'hash123', alerts: [], deltas: [], ...overrides };
}

const critAlert = { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'preinstall' } as any;

describe('content-intel query (read-only intelligence API)', () => {
  beforeEach(() => {
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', KEY_HEX);
    clearContentIntelCache();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    clearContentIntelCache();
  });

  it('returns the stored verdict with confidence, signature and history length', () => {
    const id = deriveContentId(sriFromText('q1'))!;
    recordContentIntel({
      contentId: id,
      state: 'MALICIOUS',
      evidence: evidence({ risk: 'critical', alerts: [critAlert], deltas: [critAlert] }),
      scannerVersion: CONTENT_INTEL_SCANNER_VERSION,
    });

    const r = queryContentIntel(id);
    expect(r.found).toBe(true);
    expect(r.usable).toBe(true);
    expect(r.state).toBe('MALICIOUS');
    expect(r.verdict).toBe('MALICIOUS');
    expect(r.confidence).toBeGreaterThan(0);
    expect(r.signature).toMatch(/^[0-9a-f]{64}$/);
    expect(r.historyLength).toBe(1);
    expect(r.scannerVersion).toBe(CONTENT_INTEL_SCANNER_VERSION);
    expect(r.takeover).toBe(true);
  });

  it('accepts a raw SRI and reports found=false for unknown content', () => {
    const id = deriveContentId(sriFromText('q2'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: '3.0' });

    expect(queryContentIntel(sriFromText('q2')).verdict).toBe('KNOWN_SAFE');

    const miss = queryContentIntel(sriFromText('never-seen'));
    expect(miss.found).toBe(false);
    expect(miss.usable).toBe(false);
  });

  it('marks a record from another scanner version as unusable', () => {
    const id = deriveContentId(sriFromText('q3'))!;
    recordContentIntel({
      contentId: id,
      state: 'SUSPICIOUS',
      evidence: evidence({ risk: 'high', alerts: [critAlert] }),
      scannerVersion: '2.0',
    });

    const stale = queryContentIntel(id);
    expect(stale.usable).toBe(false);
    expect(stale.reason).toBe('scanner_mismatch');

    const fresh = queryContentIntel(id, { scannerVersion: '2.0' });
    expect(fresh.usable).toBe(true);
    expect(fresh.reason).toBeUndefined();
  });

  it('marks an expired record as unusable unless a matching maxAge is supplied', () => {
    const id = deriveContentId(sriFromText('q4'))!;
    recordContentIntel({
      contentId: id,
      state: 'KNOWN_SAFE',
      evidence: evidence(),
      scannerVersion: CONTENT_INTEL_SCANNER_VERSION,
      now: Date.now() - 8 * DAY,
    });

    const r = queryContentIntel(id);
    expect(r.usable).toBe(false);
    expect(r.reason).toBe('ttl_expired');

    const fresh = queryContentIntel(id, { maxAgeMs: 10 * DAY });
    expect(fresh.usable).toBe(true);
    expect(fresh.reason).toBeUndefined();
  });

  it('reports revoked content as found but unusable', () => {
    const id = deriveContentId(sriFromText('q5'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: '3.0' });
    revokeContentIntel(id);

    const r = queryContentIntel(id);
    expect(r.found).toBe(true);
    expect(r.usable).toBe(false);
    expect(r.reason).toBe('revoked');
    expect(r.verdict).toBeUndefined();
  });

  it('rejects malformed content ids', () => {
    const r = queryContentIntel('not-an-sri');
    expect(r.found).toBe(false);
    expect(r.reason).toBe('invalid');
  });

  it('querying never mutates the record or counts as a cache hit', () => {
    const id = deriveContentId(sriFromText('q6'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: '3.0' });
    const before = lookupContentIntel(id);

    queryContentIntel(id);
    queryContentIntel(id);

    expect(lookupContentIntel(id)).toEqual(before);
  });
});
