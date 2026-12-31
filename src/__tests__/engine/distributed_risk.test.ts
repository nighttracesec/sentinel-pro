import { describe, it, expect } from 'vitest';
import {
  computeDistributedRisk,
} from '../../lib/scanner/distributed_risk';
import type { ForensicFinding } from '../../types';

const makeFinding = (overrides: Partial<ForensicFinding> = {}): ForensicFinding => ({
  type: 'OS_COMMAND_EXECUTION',
  severity: 'HIGH',
  riskLevel: 8,
  message: 'Test',
  _file: 'src/exec.ts',
  ...overrides,
});

describe('computeDistributedRisk', () => {
  it('classifies findings into attack targets', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'OS_COMMAND_EXECUTION', _file: 'src/shell.ts' }),
      makeFinding({ type: 'DOM_XSS', _file: 'src/ui.tsx' }),
    ];
    const result = computeDistributedRisk(findings);
    expect(result.targets.some(t => t.name === 'Code Execution')).toBe(true);
    expect(result.targets.some(t => t.name === 'UI / DOM')).toBe(true);
    expect(result.weightedGiniCoefficient).toBeGreaterThanOrEqual(0);
    expect(result.weightedConcentration).toBeDefined();
  });

  it('computes concentration percentages', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'OS_COMMAND_EXECUTION', _file: 'src/exec.ts' }),
      makeFinding({ type: 'OS_COMMAND_EXECUTION', _file: 'src/exec2.ts' }),
      makeFinding({ type: 'DOM_XSS', _file: 'src/ui.tsx' }),
    ];
    const result = computeDistributedRisk(findings);
    const totalPct = result.concentration.reduce((s, c) => s + c.percentage, 0);
    expect(totalPct).toBeGreaterThanOrEqual(99);
    expect(totalPct).toBeLessThanOrEqual(101);
  });

  it('identifies primary target by total risk score', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'OS_COMMAND_EXECUTION', riskLevel: 9, _file: 'src/a.ts' }),
      makeFinding({ type: 'DOM_XSS', riskLevel: 4, _file: 'src/b.ts' }),
    ];
    const result = computeDistributedRisk(findings);
    expect(result.primaryTarget).not.toBeNull();
    expect(result.weightedPrimaryTarget).toBe(result.primaryTarget?.name);
  });

  it('computes Gini coefficient for finding distribution', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'SECRET', _file: 'src/a.ts' }),
      makeFinding({ type: 'SECRET', _file: 'src/b.ts' }),
      makeFinding({ type: 'DOM_XSS', _file: 'src/c.ts' }),
      makeFinding({ type: 'OS_COMMAND_EXECUTION', _file: 'src/d.ts' }),
    ];
    const result = computeDistributedRisk(findings);
    expect(result.giniCoefficient).toBeGreaterThanOrEqual(0);
    expect(result.giniCoefficient).toBeLessThanOrEqual(1);
    expect(result.weightedGiniCoefficient).toBeGreaterThanOrEqual(0);
    expect(result.weightedGiniCoefficient).toBeLessThanOrEqual(1);
  });

  it('returns empty targets for no findings', () => {
    const result = computeDistributedRisk([], []);
    expect(result.targets).toHaveLength(0);
    expect(result.primaryTarget).toBeNull();
    expect(result.giniCoefficient).toBe(0);
    expect(result.weightedGiniCoefficient).toBe(0);
  });

  it('includes filenames from the filenames param', () => {
    const result = computeDistributedRisk([], ['src/auth/login.ts']);
    const authTarget = result.targets.find(t => t.name === 'Authentication');
    expect(authTarget).toBeDefined();
    expect(authTarget!.files).toContain('src/auth/login.ts');
  });

  it('classifies unclassified findings when no match', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'UNKNOWN_TYPE', _file: 'src/unknown.ts' }),
    ];
    const result = computeDistributedRisk(findings);
    expect(result.targets.some(t => t.name === 'Unclassified')).toBe(true);
  });

  it('accumulates risk scores per target', () => {
    const findings: ForensicFinding[] = [
      makeFinding({ type: 'OS_COMMAND_EXECUTION', riskLevel: 9, _file: 'src/a.ts' }),
      makeFinding({ type: 'OS_COMMAND_EXECUTION', riskLevel: 7, _file: 'src/b.ts' }),
    ];
    const result = computeDistributedRisk(findings);
    const codeExec = result.targets.find(t => t.name === 'Code Execution');
    expect(codeExec).toBeDefined();
    expect(codeExec!.totalRiskScore).toBe(16);
    expect(codeExec!.averageRiskScore).toBe(8);
    expect(codeExec!.weightedScore).toBeGreaterThan(0);
  });
});
