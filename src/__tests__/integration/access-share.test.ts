import { describe, it, expect } from 'vitest';
import { hashAccessPassword, verifyAccessPassword, getDurationMs } from '@/lib/access-share';

describe('Access Share Utilities', () => {
  it('hashes and verifies passwords correctly', () => {
    const password = 'test-password-123';
    const { hash, salt } = hashAccessPassword(password);
    expect(hash).toBeTruthy();
    expect(salt).toBeTruthy();
    expect(verifyAccessPassword(password, hash, salt)).toBe(true);
    expect(verifyAccessPassword('wrong-password', hash, salt)).toBe(false);
  });

  it('produces different hashes for different salts', () => {
    const { hash: h1, salt: s1 } = hashAccessPassword('password');
    const { hash: h2, salt: s2 } = hashAccessPassword('password');
    expect(s1).not.toBe(s2);
    expect(h1).not.toBe(h2);
  });

  it('getDurationMs returns correct values', () => {
    expect(getDurationMs('1d')).toBe(86400000);
    expect(getDurationMs('1w')).toBe(604800000);
    expect(getDurationMs('unlimited')).toBeNull();
    expect(getDurationMs('invalid')).toBeNull();
  });
});
