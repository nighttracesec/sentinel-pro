import { describe, it, expect } from 'vitest';
import {
  analyzeUncertainty,
} from '../../lib/scanner/uncertainty_engine';
import type { ForensicFinding } from '../../types';
import type { ProvenanceSignal } from '../../lib/scanner/code_provenance';

const makeFinding = (overrides: Partial<ForensicFinding> = {}): ForensicFinding => ({
  type: 'OS_COMMAND_EXECUTION',
  severity: 'HIGH',
  riskLevel: 8,
  message: 'Test',
  _file: 'test.ts',
  ...overrides,
});

const makeSignal = (overrides: Partial<ProvenanceSignal> = {}): ProvenanceSignal => ({
  type: 'MINIFIED_LONG_LINES',
  confidence: 0.8,
  detail: 'Test signal',
  ...overrides,
});

describe('analyzeUncertainty', () => {
  it('returns minified hypotheses for bundle signals', () => {
    const signals = [makeSignal({ type: 'MINIFIED_LONG_LINES' })];
    const result = analyzeUncertainty(signals, []);
    expect(result.primary.name).toBe('generated artifact');
  });

  it('returns AI hypotheses for AI signals', () => {
    const signals = [makeSignal({ type: 'AI_EXCESSIVE_COMMENTS', confidence: 0.6 })];
    const result = analyzeUncertainty(signals, []);
    expect(result.primary.name).toBe('ai-assisted development');
  });

  it('returns style anomaly hypotheses for style signals', () => {
    const signals = [makeSignal({ type: 'STYLE_INCONSISTENCY_QUOTES', confidence: 0.6 })];
    const result = analyzeUncertainty(signals, []);
    expect(result.primary.name).toBe('workstation compromise');
  });

  it('adds secret hypotheses when finding types include secrets', () => {
    const signals: ProvenanceSignal[] = [];
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'HARDCODED_SECRET' }),
    ];
    const result = analyzeUncertainty(signals, findings);
    expect(result.primary.name).toBe('accidental commit');
    expect(result.alternatives.some(h => h.name === 'credential harvesting')).toBe(true);
  });

  it('adds supply chain hypotheses for dependency-related findings', () => {
    const signals: ProvenanceSignal[] = [];
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'TYPOSQUATTING' }),
    ];
    const result = analyzeUncertainty(signals, findings);
    expect(result.primary.name).toBe('typosquatting attempt');
    expect(result.alternatives.some(h => h.name === 'dependency confusion')).toBe(true);
  });

  it('returns fallback when no hypotheses are matched', () => {
    const signals: ProvenanceSignal[] = [];
    const result = analyzeUncertainty(signals, []);
    expect(result.primary.name).toBe('no clear explanation');
    expect(result.confidenceLabel).toBe('high');
  });

  it('computes entropy between 0 and 1', () => {
    const signals = [makeSignal({ type: 'AI_EXCESSIVE_COMMENTS', confidence: 0.6 })];
    const result = analyzeUncertainty(signals, []);
    expect(result.entropy).toBeGreaterThanOrEqual(0);
    expect(result.entropy).toBeLessThanOrEqual(1);
  });

  it('uses findingCategories when no signals or findings provided', () => {
    const result = analyzeUncertainty([], [], ['MINIFIED_BUNDLE']);
    expect(result.primary.name).toBeTruthy();
  });

  it('assigns confidence label based on primary likelihood', () => {
    const signals = [makeSignal({ type: 'MINIFIED_LONG_LINES', confidence: 0.9 })];
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'OS_COMMAND_EXECUTION' }),
    ];
    const result = analyzeUncertainty(signals, findings);
    expect(['high', 'medium', 'low']).toContain(result.confidenceLabel);
  });

  it('includes negative hypotheses in the report', () => {
    const result = analyzeUncertainty([], []);
    expect(result.negativeHypotheses).toBeDefined();
    expect(Array.isArray(result.negativeHypotheses)).toBe(true);
  });

  it('returns negative hypotheses with valid scores', () => {
    const signals = [makeSignal({ type: 'MINIFIED_LONG_LINES', confidence: 0.8 })];
    const result = analyzeUncertainty(signals, []);
    expect(result.negativeHypotheses.length).toBeGreaterThanOrEqual(1);
    result.negativeHypotheses.forEach(h => {
      expect(h.name).toBeTruthy();
      expect(h.likelihood).toBeGreaterThanOrEqual(0);
      expect(h.likelihood).toBeLessThanOrEqual(1);
    });
  });

  it('scores bundler negative hypothesis higher for minified signals', () => {
    const signals = [makeSignal({ type: 'MINIFIED_LONG_LINES', confidence: 0.9 })];
    const result = analyzeUncertainty(signals, []);
    const bundler = result.negativeHypotheses.find(h => h.name.includes('bundler'));
    expect(bundler).toBeDefined();
    expect(bundler!.likelihood).toBeGreaterThan(0.3);
  });

  it('includes negative hypotheses sorted by likelihood descending', () => {
    const result = analyzeUncertainty([], []);
    for (let i = 1; i < result.negativeHypotheses.length; i++) {
      expect(result.negativeHypotheses[i].likelihood)
        .toBeLessThanOrEqual(result.negativeHypotheses[i - 1].likelihood);
    }
  });
});
