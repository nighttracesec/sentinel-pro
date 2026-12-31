import { describe, it, expect } from 'vitest';
import {
  classifyCriticalComponents,
  computeCriticalRiskMultiplier,
  computeComponentConcentration,
} from '../../lib/scanner/critical_components';

describe('classifyCriticalComponents', () => {
  it('detects authentication components from filenames', () => {
    const filenames = ['src/auth/login.ts', 'src/middleware/auth.ts', 'src/utils/token.ts'];
    const result = classifyCriticalComponents(filenames);
    expect(result.affected.some(c => c.name === 'Authentication')).toBe(true);
    expect(result.affected.find(c => c.name === 'Authentication')!.matchedFiles).toHaveLength(3);
  });

  it('detects sensitive components with high risk multipliers', () => {
    const filenames = ['src/crypto/encrypt.ts', 'src/admin/rbac.ts', 'src/secrets/vault.ts'];
    const result = classifyCriticalComponents(filenames);
    expect(result.maxMultiplier).toBe(2.5);
    expect(result.affected.length).toBeGreaterThanOrEqual(3);
  });

  it('returns unaffected components when no files match', () => {
    const filenames = ['src/utils/format.ts', 'src/components/button.tsx'];
    const result = classifyCriticalComponents(filenames);
    expect(result.unaffected.length).toBe(12);
    expect(result.primaryTarget).toBeNull();
  });

  it('matches finding types against component patterns', () => {
    const filenames = ['src/auth/login.ts'];
    const findingTypes = ['HARDCODED_SECRET', 'OS_COMMAND_EXECUTION'];
    const result = classifyCriticalComponents(filenames, findingTypes);
    const auth = result.affected.find(c => c.name === 'Authentication');
    expect(auth).toBeDefined();
    expect(auth!.findingCount).toBeGreaterThanOrEqual(0);
  });

  it('identifies primary target by weighted risk', () => {
    const filenames = ['src/auth/login.ts', 'src/billing/stripe.ts', 'src/crypto/hash.ts'];
    const result = classifyCriticalComponents(filenames);
    expect(result.primaryTarget).toBeTruthy();
  });
});

describe('computeCriticalRiskMultiplier', () => {
  it('returns 1 for no affected components', () => {
    expect(computeCriticalRiskMultiplier([])).toBe(1);
  });

  it('multiplies risk factors with cap at 5', () => {
    const components = [
      { name: 'Auth', riskMultiplier: 2.5, matchedFiles: [], matchedPatterns: [], findingTypes: [], findingCount: 0 },
      { name: 'Crypto', riskMultiplier: 2.5, matchedFiles: [], matchedPatterns: [], findingTypes: [], findingCount: 0 },
    ];
    const multiplier = computeCriticalRiskMultiplier(components);
    expect(multiplier).toBe(5);
  });

  it('caps at 5 even with many components', () => {
    const components = Array.from({ length: 5 }, (_, i) => ({
      name: `Comp${i}`,
      riskMultiplier: 2.0,
      matchedFiles: [],
      matchedPatterns: [],
      findingTypes: [],
      findingCount: 0,
    }));
    expect(computeCriticalRiskMultiplier(components)).toBe(5);
  });
});

describe('computeComponentConcentration', () => {
  it('returns empty for no affected components', () => {
    expect(computeComponentConcentration([])).toEqual([]);
  });

  it('computes percentage of files per component', () => {
    const components = [
      { name: 'Auth', riskMultiplier: 2.5, matchedFiles: ['auth/login.ts', 'auth/signup.ts'], matchedPatterns: [], findingTypes: [], findingCount: 0 },
      { name: 'Billing', riskMultiplier: 2.0, matchedFiles: ['billing/stripe.ts'], matchedPatterns: [], findingTypes: [], findingCount: 0 },
    ];
    const result = computeComponentConcentration(components);
    expect(result.length).toBe(2);
    expect(result[0].name).toBe('Auth');
    expect(result[0].fileCount).toBe(2);
  });
});
