/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect } from 'vitest';
import { normalizeTier } from '@/lib/plan-gate';
import { PLAN_ORDER, getPlanIndex, getCapabilities, getPlanByPrice } from '@/utils/planFeatures';

describe('normalizeTier', () => {
  it('handles ENTERPRISE', () => {
    expect(normalizeTier('Enterprise')).toBe('ENTERPRISE');
  });

  it('handles already normalized string', () => {
    expect(normalizeTier('ENTERPRISE')).toBe('ENTERPRISE');
  });

  it('handles lowercase', () => {
    expect(normalizeTier('enterprise')).toBe('ENTERPRISE');
  });

  it('handles FREE', () => {
    expect(normalizeTier('FREE')).toBe('FREE');
  });

  it('handles empty string', () => {
    expect(normalizeTier('')).toBe('');
  });
});

describe('PLAN_ORDER', () => {
  it('orders paid plans from individual coverage to governance', () => {
    expect(PLAN_ORDER).toEqual(['PRO', 'PRO_QUANTUM', 'ENTERPRISE']);
  });
});

describe('getPlanIndex', () => {
  it('returns the correct escalation index', () => {
    expect(getPlanIndex('PRO')).toBe(0);
    expect(getPlanIndex('PRO_QUANTUM')).toBe(1);
    expect(getPlanIndex('ENTERPRISE')).toBe(2);
  });

  it('returns -1 for FREE', () => {
    expect(getPlanIndex('FREE')).toBe(-1);
  });
});

describe('getCapabilities', () => {
  it('returns ENTERPRISE caps for ENTERPRISE', () => {
    const caps = getCapabilities('ENTERPRISE');
    expect(caps.MAX_REPOS).toBe(9999);
    expect(caps.EDS_MODE).toBe('oracle');
  });

  it('returns the bounded PRO_QUANTUM capabilities', () => {
    const caps = getCapabilities('PRO_QUANTUM');
    expect(caps.MAX_REPOS).toBe(10);
    expect(caps.githubAppAutoScan).toBe(true);
    expect(caps.reportSigningCertified).toBe(false);
  });

  it('returns the bounded PRO capabilities', () => {
    const caps = getCapabilities('PRO');
    expect(caps.MAX_REPOS).toBe(3);
    expect(caps.githubAppAutoScan).toBe(false);
  });

  it('falls back to ZERO_CAPABILITIES for unknown tier', () => {
    const caps = getCapabilities('NONEXISTENT');
    expect(caps.MAX_REPOS).toBe(0);
  });

  it('handles null/undefined', () => {
    expect(getCapabilities(null as any).MAX_REPOS).toBe(0);
    expect(getCapabilities(undefined).MAX_REPOS).toBe(0);
  });
});

describe('getPlanByPrice', () => {
  it('returns ENTERPRISE for 789.99', () => {
    expect(getPlanByPrice(789.99)).toBe('ENTERPRISE');
  });

  it('maps the configured lower plan prices', () => {
    expect(getPlanByPrice(39.99)).toBe('PRO');
    expect(getPlanByPrice(79.99)).toBe('PRO_QUANTUM');
  });
});
