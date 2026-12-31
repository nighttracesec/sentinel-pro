/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect } from 'vitest';
import { computeSecurityDiff, getTrendLabel, getTrendColor } from '../../lib/security-diff';
import type { ForensicFinding } from '@/types';

function makeFinding(type: string, file: string, severity: string, description: string, overrides?: { line?: number; evidence?: string }): ForensicFinding {
  return {
    type,
    _file: file,
    severity: severity as any,
    description,
    message: description,
    line_number: overrides?.line || 1,
    evidence: overrides?.evidence || '',
  };
}

describe('computeSecurityDiff', () => {
  it('returns empty diff for identical findings', () => {
    const findings: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/config.ts', 'HIGH', 'API key hardcoded'),
    ];
    const current = { findings, breakdown: { secrets: 1, injections: 0, vulnerable_deps: 0, files_analyzed: 1 }, risk_score: 50 };
    const previous = { findings, breakdown: { secrets: 1, injections: 0, vulnerable_deps: 0, files_analyzed: 1 }, risk_score: 50, created_at: '2026-01-01' };

    const diff = computeSecurityDiff(current, previous);
    expect(diff.new_findings).toBe(0);
    expect(diff.resolved_findings).toBe(0);
    expect(diff.changed_findings).toBe(0);
    expect(diff.risk_delta).toBe(0);
  });

  it('detects new findings', () => {
    const prev: ForensicFinding[] = [makeFinding('HARDCODED_SECRET', 'src/config.ts', 'HIGH', 'API key')];
    const curr: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/config.ts', 'HIGH', 'API key'),
      makeFinding('SQL_INJECTION_RISK', 'src/query.ts', 'CRITICAL', 'Raw SQL concat'),
    ];

    const diff = computeSecurityDiff(
      { findings: curr, breakdown: { secrets: 1, injections: 1, vulnerable_deps: 0, files_analyzed: 2 }, risk_score: 80 },
      { findings: prev, breakdown: { secrets: 1, injections: 0, vulnerable_deps: 0, files_analyzed: 1 }, risk_score: 50, created_at: '2026-01-01' },
    );

    expect(diff.new_findings).toBe(1);
    expect(diff.new_items[0].type).toBe('SQL_INJECTION_RISK');
    expect(diff.risk_delta).toBe(30);
  });

  it('detects resolved findings', () => {
    const prev: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/config.ts', 'HIGH', 'API key'),
      makeFinding('OS_COMMAND_EXECUTION', 'src/deploy.sh', 'CRITICAL', 'Shell exec'),
    ];
    const curr: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'src/config.ts', 'HIGH', 'API key'),
    ];

    const diff = computeSecurityDiff(
      { findings: curr, breakdown: { secrets: 1, injections: 0, vulnerable_deps: 0, files_analyzed: 1 }, risk_score: 30 },
      { findings: prev, breakdown: { secrets: 1, injections: 0, vulnerable_deps: 1, files_analyzed: 2 }, risk_score: 80, created_at: '2026-01-01' },
    );

    expect(diff.resolved_findings).toBe(1);
    expect(diff.resolved_items[0].type).toBe('OS_COMMAND_EXECUTION');
    expect(diff.prev_scan_date).toBe('2026-01-01');
  });

  it('detects severity changes', () => {
    const prev: ForensicFinding[] = [makeFinding('HARDCODED_SECRET', 'src/config.ts', 'HIGH', 'API key in env var')];
    const curr: ForensicFinding[] = [makeFinding('HARDCODED_SECRET', 'src/config.ts', 'MEDIUM', 'API key in env var')];

    const diff = computeSecurityDiff(
      { findings: curr, breakdown: { secrets: 1, injections: 0, vulnerable_deps: 0, files_analyzed: 1 }, risk_score: 30 },
      { findings: prev, breakdown: { secrets: 1, injections: 0, vulnerable_deps: 0, files_analyzed: 1 }, risk_score: 50, created_at: '2026-01-01' },
    );

    expect(diff.changed_findings).toBe(1);
    expect(diff.new_findings).toBe(0);
    expect(diff.changed_items[0].severity).toContain('HIGH → MEDIUM');
  });

  it('correctly breaks down by category', () => {
    const prev: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'a.ts', 'HIGH', 'token'),
      makeFinding('SQL_INJECTION_RISK', 'b.ts', 'CRITICAL', 'sql'),
    ];
    const curr: ForensicFinding[] = [
      makeFinding('HARDCODED_SECRET', 'a.ts', 'HIGH', 'token'),
      makeFinding('AI_GENERIC_ERROR_HANDLING', 'c.ts', 'MEDIUM', 'generic error'),
    ];

    const diff = computeSecurityDiff(
      { findings: curr, breakdown: { secrets: 1, injections: 0, vulnerable_deps: 0, files_analyzed: 2 }, risk_score: 40 },
      { findings: prev, breakdown: { secrets: 1, injections: 1, vulnerable_deps: 0, files_analyzed: 2 }, risk_score: 60, created_at: '2026-01-01' },
    );

    expect(diff.breakdown.injections.new).toBe(0);
    expect(diff.breakdown.ai_patterns.new).toBe(1);
  });
});

describe('getTrendLabel', () => {
  it('returns CRITICAL_UP for delta > 10', () => expect(getTrendLabel(15)).toBe('CRITICAL_UP'));
  it('returns UP for delta > 3', () => expect(getTrendLabel(5)).toBe('UP'));
  it('returns CRITICAL_DOWN for delta < -10', () => expect(getTrendLabel(-12)).toBe('CRITICAL_DOWN'));
  it('returns DOWN for delta < -3', () => expect(getTrendLabel(-5)).toBe('DOWN'));
  it('returns STABLE for delta between -3 and 3', () => expect(getTrendLabel(2)).toBe('STABLE'));
});

describe('getTrendColor', () => {
  it('returns red for CRITICAL_UP', () => expect(getTrendColor('CRITICAL_UP')).toContain('red'));
  it('returns green for DOWN', () => expect(getTrendColor('DOWN')).toContain('green'));
});
