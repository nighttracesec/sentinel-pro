/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect } from 'vitest';
import { correlateFindings } from '../../lib/correlated-findings';
import type { ForensicFinding } from '@/types';

function makeFinding(type: string, file: string, severity: string, description: string, overrides?: Record<string, unknown>): ForensicFinding {
  return {
    type,
    _file: file,
    severity: severity as any,
    description,
    message: description,
    line_number: 1,
    ...overrides,
  } as ForensicFinding;
}

function makeScan(id: string, date: string, findings: ForensicFinding[]) {
  return { id, created_at: date, findings };
}

describe('correlateFindings', () => {
  it('returns empty report for no findings', () => {
    const result = correlateFindings([], []);
    expect(result.clusters).toHaveLength(0);
    expect(result.total_findings).toBe(0);
    expect(result.risk_score).toBe(0);
    expect(result.summary).toContain('No significant finding');
  });

  it('detects file hotspot when file has 3+ findings across 2+ types', () => {
    const current: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/config.ts', 'CRITICAL', 'API key found'),
      makeFinding('SQL_INJECTION_RISK', 'src/config.ts', 'HIGH', 'Raw SQL'),
      makeFinding('UNSAFE_EVAL', 'src/config.ts', 'MEDIUM', 'eval detected'),
    ];
    const result = correlateFindings(current, []);
    const hotspots = result.clusters.filter(c => c.type === 'file_hotspot');
    expect(hotspots.length).toBeGreaterThanOrEqual(1);
    expect(hotspots[0].metadata?.file).toBe('src/config.ts');
    expect(hotspots[0].count).toBe(3);
  });

  it('detects co-occurrence patterns', () => {
    const current: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/auth.ts', 'CRITICAL', 'API key'),
      makeFinding('OUTBOUND_NETWORK', 'src/network.ts', 'HIGH', 'fetch call'),
    ];
    const result = correlateFindings(current, []);
    const coPatterns = result.clusters.filter(c => c.type === 'co_occurrence');
    expect(coPatterns.length).toBeGreaterThanOrEqual(1);
    expect(coPatterns.some(c => c.label.includes('Credential'))).toBe(true);
  });

  it('detects type trends across historical scans', () => {
    const current: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/config.ts', 'CRITICAL', 'hardcoded key'),
    ];
    const historical = [
      makeScan('s1', '2026-01-01', [makeFinding('HARDCODED_SECRET', 'src/config.ts', 'CRITICAL', 'key')]),
      makeScan('s2', '2026-02-01', [makeFinding('HARDCODED_SECRET', 'src/other.ts', 'HIGH', 'another key')]),
      makeScan('s3', '2026-03-01', [makeFinding('HARDCODED_SECRET', 'src/db.ts', 'MEDIUM', 'db password')]),
    ];
    const result = correlateFindings(current, historical);
    const trends = result.clusters.filter(c => c.type === 'type_trend');
    expect(trends.length).toBeGreaterThanOrEqual(1);
    const hcTrend = trends.find(t => t.metadata?.type === 'HARDCODED_SECRET');
    expect(hcTrend).toBeDefined();
    expect(hcTrend!.count).toBeGreaterThanOrEqual(3);
  });

  it('detects persistent findings (same fingerprint across scans)', () => {
    const finding = makeFinding('UNSAFE_EVAL', 'src/app.js', 'HIGH', 'eval in render');
    const current = [finding];
    const historical = [
      makeScan('s1', '2026-01-01', [finding]),
      makeScan('s2', '2026-02-01', [finding]),
    ];
    const result = correlateFindings(current, historical);
    const persistent = result.clusters.filter(c => c.type === 'persistent');
    expect(persistent.length).toBeGreaterThanOrEqual(1);
  });

  it('detects attack pattern cluster with 3+ high severity findings', () => {
    const current: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/a.ts', 'CRITICAL', 'key'),
      makeFinding('OS_COMMAND_EXECUTION', 'src/b.ts', 'CRITICAL', 'exec'),
      makeFinding('OUTBOUND_NETWORK', 'src/c.ts', 'HIGH', 'fetch'),
      makeFinding('UNSAFE_EVAL', 'src/d.ts', 'HIGH', 'eval'),
    ];
    const result = correlateFindings(current, []);
    const attacks = result.clusters.filter(c => c.type === 'attack_pattern');
    expect(attacks.length).toBeGreaterThanOrEqual(1);
    expect(attacks[0].severity).toBe('CRITICAL');
  });

  it('sorts clusters by score descending', () => {
    const findings: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/a.ts', 'CRITICAL', 'key'),
      makeFinding('OUTBOUND_NETWORK', 'src/a.ts', 'HIGH', 'fetch'),
      makeFinding('UNSAFE_EVAL', 'src/a.ts', 'MEDIUM', 'eval'),
      makeFinding('HARDCODED_SECRET', 'src/b.ts', 'CRITICAL', 'key2'),
      makeFinding('OUTBOUND_NETWORK', 'src/b.ts', 'HIGH', 'fetch2'),
      makeFinding('HARDCODED_SECRET', 'src/c.ts', 'HIGH', 'key3'),
      makeFinding('SQL_INJECTION_RISK', 'src/c.ts', 'CRITICAL', 'sql'),
      makeFinding('OS_COMMAND_EXECUTION', 'src/c.ts', 'CRITICAL', 'exec'),
    ];
    const result = correlateFindings(findings, []);
    for (let i = 1; i < result.clusters.length; i++) {
      expect(result.clusters[i].score).toBeLessThanOrEqual(result.clusters[i - 1].score);
    }
  });

  it('reports hot files correctly', () => {
    const current: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/hot.ts', 'CRITICAL', 'key'),
      makeFinding('UNSAFE_EVAL', 'src/hot.ts', 'HIGH', 'eval'),
      makeFinding('SQL_INJECTION_RISK', 'src/hot.ts', 'MEDIUM', 'sql'),
    ];
    const result = correlateFindings(current, []);
    expect(result.hot_files).toContain('src/hot.ts');
  });

  it('handles empty historical scans gracefully', () => {
    const current: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/a.ts', 'HIGH', 'key'),
    ];
    const result = correlateFindings(current, []);
    expect(result.total_findings).toBe(1);
    expect(result.clusters.length).toBe(0);
    expect(result.hot_files).toHaveLength(0);
  });

  it('returns summary based on risk score', () => {
    const many: ForensicFinding[] = [];
    for (let i = 0; i < 10; i++) {
      many.push(makeFinding('HARDCODED_SECRET', `src/f${i}.ts`, 'CRITICAL', `key ${i}`));
    }
    const result = correlateFindings(many, []);
    expect(result.risk_score).toBeGreaterThanOrEqual(0);
    expect(typeof result.summary).toBe('string');
  });

  it('does not create clusters for single finding across single scan', () => {
    const result = correlateFindings(
      [makeFinding('UNSAFE_EVAL', 'src/a.ts', 'LOW', 'minor eval')],
      [],
    );
    expect(result.clusters).toHaveLength(0);
  });

  it('correlateFindings handles ForensicFinding severity variants', () => {
    const customFinding = makeFinding('DOM_XSS', 'src/ui.jsx', 'HIGH', 'innerHTML usage', {
      evidence: '<div id={userInput}>',
      source_engine: 'AST',
      context: 'PRODUCTION',
    });
    const current = [
      customFinding,
      makeFinding('UNSAFE_EVAL', 'src/ui.jsx', 'MEDIUM', 'eval in event'),
    ];
    const result = correlateFindings(current, []);
    expect(result.total_findings).toBe(2);
  });
});
