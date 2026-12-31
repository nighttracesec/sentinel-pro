/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';
import { getDb } from '../../lib/local-db';
import {
  recordContentIntel,
  revokeContentIntel,
  deriveContentId,
  clearContentIntelCache,
  type ContentIntelEvidence,
} from '../../lib/scanner/content_intel';
import {
  emit,
  observeFetchDuration,
  observeAnalysisDuration,
  clearContentIntelTelemetry,
  getContentIntelTelemetrySnapshot,
} from '../../lib/scanner/content_intel_telemetry';

const KEY_HEX = 'a'.repeat(64);
const DAY_MS = 24 * 60 * 60 * 1000;

function sriFromText(text: string): string {
  return `sha512-${crypto.createHash('sha512').update(text).digest('base64')}`;
}

function evidence(overrides: Partial<ContentIntelEvidence> = {}): ContentIntelEvidence {
  return { risk: 'low', manifestHash: 'hash123', alerts: [], deltas: [], ...overrides };
}

const critAlert = { type: 'EVOLUTION_NEW_LIFECYCLE_HOOK', severity: 'CRITICAL', riskLevel: 10, message: 'preinstall' } as any;

describe('content-intel telemetry: counting and ratios', () => {
  beforeEach(() => {
    clearContentIntelTelemetry();
  });

  it('aggregates events and derives the hit ratio', () => {
    emit('cache_hit');
    emit('cache_hit');
    emit('cache_miss');
    emit('reputation_hit');
    emit('reputation_hit');

    const s = getContentIntelTelemetrySnapshot(30);
    expect(s.cacheHits).toBe(2);
    expect(s.cacheMisses).toBe(1);
    expect(s.reputationHits).toBe(2);
    expect(s.cacheHitRatio).toBeCloseTo(4 / 5);
  });

  it('windows by day: events older than the window are excluded', () => {
    const old = Date.now() - 40 * DAY_MS;
    emit('cache_hit', undefined, old);
    emit('cache_miss');

    const s30 = getContentIntelTelemetrySnapshot(30);
    expect(s30.cacheHits).toBe(0);
    expect(s30.cacheMisses).toBe(1);

    const s45 = getContentIntelTelemetrySnapshot(45);
    expect(s45.cacheHits).toBe(1);
  });

  it('tracks bytes saved and estimates time saved from measured durations', () => {
    observeFetchDuration(100);
    observeFetchDuration(300);
    observeAnalysisDuration(250);
    emit('reputation_hit');
    emit('reputation_hit');
    emit('cache_hit', { bytesSaved: 1000 });

    const s = getContentIntelTelemetrySnapshot(30);
    expect(s.bytesSaved).toBe(1000);
    expect(s.downloadTimeSavedMs).toBe(2 * 200);
    expect(s.analysisTimeSavedMs).toBe(250);
  });

  it('clear resets counters, ratios and persisted rows', () => {
    emit('cache_miss');
    emit('reputation_hit');
    getContentIntelTelemetrySnapshot();
    expect(getDb().prepare('SELECT day FROM content_intel_stats').all().length).toBeGreaterThan(0);

    clearContentIntelTelemetry();

    const s = getContentIntelTelemetrySnapshot(30);
    expect(s.cacheMisses).toBe(0);
    expect(s.cacheHitRatio).toBe(0);
    expect(getDb().prepare('SELECT day FROM content_intel_stats').all().length).toBe(0);
  });

  it('breaks down why cached records were not usable as hits', () => {
    emit('cache_false_hit');
    emit('cache_expired');
    emit('cache_expired');
    emit('cache_revoked');
    emit('cache_scanner_upgrade');

    const s = getContentIntelTelemetrySnapshot(30);
    expect(s.missReasons).toEqual({
      cacheFalseHit: 1,
      cacheExpired: 2,
      cacheRevoked: 1,
      cacheScannerUpgrade: 1,
    });
  });

  it('distributes served hits by verdict state', () => {
    emit('cache_hit', { verdict: 'KNOWN_SAFE' });
    emit('cache_hit', { verdict: 'KNOWN_SAFE' });
    emit('cache_hit', { verdict: 'SUSPICIOUS' });
    emit('cache_hit', { verdict: 'MALICIOUS' });

    const s = getContentIntelTelemetrySnapshot(30);
    expect(s.stateDistribution.knownSafe).toEqual({ count: 2, pct: 50 });
    expect(s.stateDistribution.suspicious).toEqual({ count: 1, pct: 25 });
    expect(s.stateDistribution.malicious).toEqual({ count: 1, pct: 25 });
  });

  it('estimates the USD cost the cache avoided', () => {
    observeFetchDuration(100);
    observeAnalysisDuration(200);
    emit('reputation_hit');
    emit('reputation_hit');
    emit('cache_hit', { bytesSaved: 1024 * 1024 });

    const s = getContentIntelTelemetrySnapshot(30);
    expect(s.estimatedCostSavedUsd).toBeGreaterThan(0);
  });

  it('exposes a zero-filled daily series for charts', () => {
    const old = Date.now() - 5 * DAY_MS;
    emit('cache_hit', undefined, old);
    emit('cache_miss');
    emit('reputation_hit');

    const s = getContentIntelTelemetrySnapshot(10);
    expect(s.dailySeries).toHaveLength(10);
    expect(s.dailySeries[4].cacheHits).toBe(1);
    expect(s.dailySeries[4].cacheHitRatio).toBe(1);
    expect(s.dailySeries[9].cacheMisses).toBe(1);
    expect(s.dailySeries[9].reputationHits).toBe(1);
    expect(new Set(s.dailySeries.map((p) => p.day)).size).toBe(10);
  });
});

describe('content-intel telemetry: knowledge + quality from records', () => {
  beforeEach(() => {
    vi.stubEnv('SENTINEL_CONTENT_INTEL_KEY', KEY_HEX);
    clearContentIntelTelemetry();
    clearContentIntelCache();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    clearContentIntelTelemetry();
    clearContentIntelCache();
  });

  it('counts new content, revalidations, upgrades and revocations', () => {
    const id = deriveContentId(sriFromText('telemetry'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: '3.0' });
    recordContentIntel({ contentId: id, state: 'MALICIOUS', evidence: evidence({ risk: 'critical', alerts: [critAlert] }), scannerVersion: '3.1' });
    revokeContentIntel(id);

    const s = getContentIntelTelemetrySnapshot(30);
    expect(s.newContentIds).toBe(1);
    expect(s.revalidations).toBe(1);
    expect(s.scannerUpgrades).toBe(1);
    expect(s.revocations).toBe(1);
    expect(s.knownContentIds).toBe(1);
  });

  it('derives quality metrics from the persisted records', () => {
    const id = deriveContentId(sriFromText('quality'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: '3.0' });
    recordContentIntel({ contentId: id, state: 'MALICIOUS', evidence: evidence({ risk: 'critical', alerts: [critAlert], deltas: [critAlert] }), scannerVersion: '3.1' });

    const q = getContentIntelTelemetrySnapshot(30).quality;
    expect(q.knownRecords).toBe(1);
    expect(q.historyLengthAvg).toBe(2);
    expect(q.averageRevalidations).toBe(1);
    expect(q.averageAgeMs).toBeGreaterThanOrEqual(0);
    expect(q.confidenceGrowthAvg).toBeGreaterThan(0);
  });

  it('reports knowledge growth relative to the known base', () => {
    const id = deriveContentId(sriFromText('growth'))!;
    recordContentIntel({ contentId: id, state: 'KNOWN_SAFE', evidence: evidence(), scannerVersion: '3.0' });

    const s = getContentIntelTelemetrySnapshot(30);
    expect(s.knownContentIds).toBe(1);
    expect(s.newContentIds).toBe(1);
    expect(s.knowledgeGrowthRate).toBe(1);
  });
});
