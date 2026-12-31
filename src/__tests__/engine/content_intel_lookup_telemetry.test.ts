import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import Database from 'better-sqlite3';
import {
  recordLookupTelemetry,
  recordMatchTelemetry,
  clearContentIntelLookupTelemetry,
  getContentIntelLookupSnapshot,
} from '../../lib/scanner/content_intel_lookup_telemetry';

const DAY_MS = 24 * 60 * 60 * 1000;

const dbMocks = vi.hoisted(() => ({ getDb: vi.fn() }));

vi.mock('@/lib/local-db', () => ({ getDb: dbMocks.getDb }));

describe('content-intel lookup telemetry', () => {
  let db: Database.Database;

  beforeEach(() => {
    db = new Database(':memory:');
    db.exec('CREATE TABLE IF NOT EXISTS intel_lookup_stats (day TEXT PRIMARY KEY, stats_json TEXT NOT NULL);');
    dbMocks.getDb.mockReset();
    dbMocks.getDb.mockReturnValue(db);
    clearContentIntelLookupTelemetry();
  });

  afterEach(() => {
    clearContentIntelLookupTelemetry();
    db.close();
  });

  it('increments queries, hits and usable counters and derives rates', () => {
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 5 });
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 7 });
    recordLookupTelemetry({ found: false, usable: false, reason: 'invalid', latencyMs: 1 });

    const s = getContentIntelLookupSnapshot(30);
    expect(s.queries).toBe(3);
    expect(s.hits).toBe(2);
    expect(s.usableHits).toBe(2);
    expect(s.hitRate).toBeCloseTo(2 / 3);
    expect(s.usableRate).toBeCloseTo(2 / 3);
  });

  it('buckets miss reasons per reason', () => {
    recordLookupTelemetry({ found: false, usable: false, reason: 'invalid', latencyMs: 1 });
    recordLookupTelemetry({ found: true, usable: false, reason: 'revoked', latencyMs: 2 });
    recordLookupTelemetry({ found: true, usable: false, reason: 'revoked', latencyMs: 3 });
    recordLookupTelemetry({ found: true, usable: false, reason: 'not_decisive', latencyMs: 4 });
    recordLookupTelemetry({ found: true, usable: false, reason: 'scanner_mismatch', latencyMs: 5 });
    recordLookupTelemetry({ found: true, usable: false, reason: 'ttl_expired', latencyMs: 6 });

    const s = getContentIntelLookupSnapshot(30);
    expect(s.missesByReason).toEqual({
      invalid: 1,
      revoked: 2,
      not_decisive: 1,
      scanner_mismatch: 1,
      ttl_expired: 1,
    });
  });

  it('computes average and p95 latency from a known sample set', () => {
    for (let ms = 10; ms <= 1000; ms += 10) {
      recordLookupTelemetry({ found: true, usable: true, latencyMs: ms });
    }
    const s = getContentIntelLookupSnapshot(30);
    expect(s.avgLatencyMs).toBeCloseTo(505);
    expect(s.p95LatencyMs).toBe(950);
  });

  it('clear wipes counters and persisted rows', () => {
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 1 });
    getContentIntelLookupSnapshot();
    expect(db.prepare('SELECT day FROM intel_lookup_stats').all().length).toBeGreaterThan(0);

    clearContentIntelLookupTelemetry();

    const s = getContentIntelLookupSnapshot(30);
    expect(s.queries).toBe(0);
    expect(s.hits).toBe(0);
    expect(db.prepare('SELECT day FROM intel_lookup_stats').all().length).toBe(0);
  });

  it('zero-fills a fresh snapshot with all five miss reasons present', () => {
    const s = getContentIntelLookupSnapshot(30);
    expect(s.queries).toBe(0);
    expect(s.hits).toBe(0);
    expect(s.usableHits).toBe(0);
    expect(s.hitRate).toBe(0);
    expect(s.usableRate).toBe(0);
    expect(s.avgLatencyMs).toBe(0);
    expect(s.p95LatencyMs).toBe(0);
    expect(s.missesByReason).toEqual({ invalid: 0, revoked: 0, not_decisive: 0, scanner_mismatch: 0, ttl_expired: 0 });
    expect(s.matches).toBe(0);
    expect(s.matchesByState).toEqual({ NO_MATCH: 0, OBSERVED: 0, CORROBORATED: 0, MALICIOUS: 0 });
    expect(s.newBehaviorMatches).toBe(0);
    expect(s.artifactMismatchMatches).toBe(0);
    expect(s.usableMatches).toBe(0);
    expect(s.dailySeries).toHaveLength(30);
  });

  it('recordMatchTelemetry accumulates match counters alongside lookups', () => {
    recordMatchTelemetry({ state: 'MALICIOUS', usable: true, newBehavior: true, artifactMismatch: false, latencyMs: 9 });
    recordMatchTelemetry({ state: 'CORROBORATED', usable: true, newBehavior: false, artifactMismatch: false, latencyMs: 6 });
    recordMatchTelemetry({ state: 'OBSERVED', usable: false, newBehavior: true, artifactMismatch: true, latencyMs: 4 });
    recordMatchTelemetry({ state: 'NO_MATCH', usable: false, newBehavior: false, artifactMismatch: false, latencyMs: 2 });

    const s = getContentIntelLookupSnapshot(30);
    expect(s.matches).toBe(4);
    expect(s.matchesByState).toEqual({ NO_MATCH: 1, OBSERVED: 1, CORROBORATED: 1, MALICIOUS: 1 });
    expect(s.newBehaviorMatches).toBe(2);
    expect(s.artifactMismatchMatches).toBe(1);
    expect(s.usableMatches).toBe(2);
    expect(s.queries).toBe(0);
  });

  it('match telemetry shares the latency sample distribution with lookups', () => {
    recordMatchTelemetry({ state: 'MALICIOUS', usable: true, newBehavior: true, artifactMismatch: false, latencyMs: 100 });
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 300 });
    recordMatchTelemetry({ state: 'OBSERVED', usable: false, newBehavior: false, artifactMismatch: false, latencyMs: 500 });

    const s = getContentIntelLookupSnapshot(30);
    expect(s.avgLatencyMs).toBeCloseTo(300);
    expect(s.p95LatencyMs).toBe(500);
  });

  it('match telemetry persists across reload and clear wipes it', () => {
    recordMatchTelemetry({ state: 'MALICIOUS', usable: true, newBehavior: true, artifactMismatch: false, latencyMs: 3 });

    clearContentIntelLookupTelemetry();
    recordMatchTelemetry({ state: 'MALICIOUS', usable: true, newBehavior: false, artifactMismatch: false, latencyMs: 2 });

    const s = getContentIntelLookupSnapshot(30);
    expect(s.matches).toBe(1);
    expect(s.matchesByState.MALICIOUS).toBe(1);

    clearContentIntelLookupTelemetry();
    expect(getContentIntelLookupSnapshot(30).matches).toBe(0);
    expect(db.prepare('SELECT day FROM intel_lookup_stats').all().length).toBe(0);
  });

  it('excludes events older than the requested window', () => {
    const old = Date.now() - 40 * DAY_MS;
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 1 }, old);
    recordLookupTelemetry({ found: false, usable: false, reason: 'invalid', latencyMs: 2 });

    const s30 = getContentIntelLookupSnapshot(30);
    expect(s30.queries).toBe(1);
    expect(s30.hits).toBe(0);

    const s45 = getContentIntelLookupSnapshot(45);
    expect(s45.queries).toBe(2);
    expect(s45.hits).toBe(1);
  });

  it('builds a zero-filled daily series across the window', () => {
    const old = Date.now() - 5 * DAY_MS;
    recordLookupTelemetry({ found: true, usable: true, latencyMs: 3 }, old);
    recordLookupTelemetry({ found: false, usable: false, reason: 'invalid', latencyMs: 1 });

    const s = getContentIntelLookupSnapshot(10);
    expect(s.dailySeries).toHaveLength(10);
    expect(s.dailySeries[4].queries).toBe(1);
    expect(s.dailySeries[4].hitRatio).toBe(1);
    expect(s.dailySeries[9].queries).toBe(1);
    expect(s.dailySeries[9].hitRatio).toBe(0);
    expect(new Set(s.dailySeries.map((p) => p.day)).size).toBe(10);
  });

  it('never throws and stays best-effort when the db rejects', () => {
    dbMocks.getDb.mockImplementation(() => {
      throw new Error('db closed');
    });
    expect(() => recordLookupTelemetry({ found: true, usable: true, latencyMs: 3 })).not.toThrow();
    expect(() => getContentIntelLookupSnapshot(30)).not.toThrow();
    expect(() => clearContentIntelLookupTelemetry()).not.toThrow();
  });
});
