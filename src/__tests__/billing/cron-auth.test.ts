import { describe, it, expect } from 'vitest';
import { timingSafeBearerCompare } from '@/lib/cron-auth';

describe('timingSafeBearerCompare (P5 shared cron auth helper)', () => {
  it('returns false when no Authorization header is present', () => {
    expect(timingSafeBearerCompare(null, 'test-secret')).toBe(false);
  });

  it('accepts the exact `Bearer ${secret}` value', () => {
    expect(timingSafeBearerCompare('Bearer test-secret', 'test-secret')).toBe(true);
  });

  it('rejects a wrong secret', () => {
    expect(timingSafeBearerCompare('Bearer wrong-secret', 'test-secret')).toBe(false);
  });

  it('rejects a non-Bearer scheme', () => {
    expect(timingSafeBearerCompare('Basic abc', 'test-secret')).toBe(false);
  });

  it('rejects values of different lengths without throwing (fixed-length digest)', () => {
    expect(timingSafeBearerCompare('Bearer short', 'test-secret')).toBe(false);
    expect(timingSafeBearerCompare(`Bearer ${'a'.repeat(200)}`, 'test-secret')).toBe(false);
  });
});
