/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, it, expect } from 'vitest';
import { normalizeTier } from '@/lib/plan-gate';
import { PLAN_ORDER } from '@/utils/planFeatures';

function getPlanIdx(tier: string): number {
  return PLAN_ORDER.indexOf(normalizeTier(tier) as any);
}

describe('Plan index', () => {
  it('orders the three commercial plans correctly', () => {
    expect(getPlanIdx('PRO')).toBe(0);
    expect(getPlanIdx('PRO_QUANTUM')).toBe(1);
    expect(getPlanIdx('ENTERPRISE')).toBe(2);
  });

  it('FREE returns -1', () => {
    expect(getPlanIdx('FREE')).toBe(-1);
  });

  it('recognizes PRO_QUANTUM as an active tier', () => {
    const idx = getPlanIdx('PRO_QUANTUM');
    expect(idx).toBe(1);
  });
});

describe('Database tier normalization in change-plan flow', () => {
  it('normalizes tier read from database before comparison', () => {
    const dbTier = 'Enterprise';
    const currentTier = normalizeTier(dbTier);
    expect(currentTier).toBe('ENTERPRISE');

    const currentIdx = PLAN_ORDER.indexOf(currentTier as any);
    expect(currentIdx).toBe(2);
  });
});
