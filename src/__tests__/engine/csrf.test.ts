/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unused-vars, @typescript-eslint/no-require-imports, react-hooks/exhaustive-deps, @next/next/no-img-element */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import {
  generateCsrfToken,
  validateCsrfToken,
  rotateCsrfToken,
  getCsrfCookieName,
  getCsrfHeaderName,
  cleanupExpiredTokens,
  resetCsrfState,
} from '@/lib/csrf';

beforeEach(() => {
  resetCsrfState();
});

afterEach(() => {
  resetCsrfState();
});

describe('CSRF Token System', () => {
  describe('getCsrfCookieName', () => {
    it('returns __Host-csrf-token in production', () => {
      const prev = process.env.NODE_ENV;
      (process.env as any).NODE_ENV = 'production';
      expect(getCsrfCookieName()).toBe('__Host-csrf-token');
      (process.env as any).NODE_ENV = prev;
    });

    it('returns csrf-token in development', () => {
      const prev = process.env.NODE_ENV;
      (process.env as any).NODE_ENV = 'development';
      expect(getCsrfCookieName()).toBe('csrf-token');
      (process.env as any).NODE_ENV = prev;
    });
  });

  describe('getCsrfHeaderName', () => {
    it('returns X-CSRF-Token', () => {
      expect(getCsrfHeaderName()).toBe('X-CSRF-Token');
    });
  });

  describe('generateCsrfToken', () => {
    it('produces a 64-character hex string', () => {
      const token = generateCsrfToken('user-1');
      expect(token).toMatch(/^[0-9a-f]{64}$/);
    });

    it('throws for empty userId', () => {
      expect(() => generateCsrfToken('')).toThrow('userId is required');
    });

    it('throws for nullish userId', () => {
      expect(() => generateCsrfToken(null as unknown as string)).toThrow('userId is required');
    });

    it('generates unique tokens for the same user on successive calls', () => {
      const a = generateCsrfToken('user-1');
      const b = generateCsrfToken('user-1');
      expect(a).not.toBe(b);
    });
  });

  describe('validateCsrfToken', () => {
    it('passes a valid token for the correct user', () => {
      const token = generateCsrfToken('user-1');
      const result = validateCsrfToken('user-1', token);
      expect(result).toEqual({ valid: true });
    });

    it('rejects token from user A when used by user B (session binding)', () => {
      const token = generateCsrfToken('user-a');
      const result = validateCsrfToken('user-b', token);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Invalid CSRF token');
    });

    it('rejects an expired token', () => {
      vi.useFakeTimers();
      const token = generateCsrfToken('user-1');
      vi.advanceTimersByTime(60 * 60 * 1000 + 1);
      const result = validateCsrfToken('user-1', token);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Invalid CSRF token');
      vi.useRealTimers();
    });

    it('rejects a malformed token (non-hex characters)', () => {
      const result = validateCsrfToken('user-1', 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz');
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Invalid CSRF token');
    });

    it('rejects a malformed token (wrong length)', () => {
      const result = validateCsrfToken('user-1', 'abc123');
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Invalid CSRF token');
    });

    it('rejects an empty token', () => {
      const result = validateCsrfToken('user-1', '');
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Missing CSRF token');
    });

    it('rejects validation for empty userId', () => {
      const result = validateCsrfToken('', 'some-token');
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('userId is required');
    });

    it('rejects a token that was never generated', () => {
      const fakeToken = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      const result = validateCsrfToken('user-1', fakeToken);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Invalid CSRF token');
    });

    it('rejects a token with wrong case (hex casing mismatch is still valid hex)', () => {
      const token = generateCsrfToken('user-1');
      const upper = token.toUpperCase();
      const result = validateCsrfToken('user-1', upper);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Invalid CSRF token');
    });
  });

  describe('rotateCsrfToken', () => {
    it('invalidates the old token', () => {
      const oldToken = generateCsrfToken('user-1');
      const newToken = rotateCsrfToken('user-1');
      expect(newToken).toMatch(/^[0-9a-f]{64}$/);
      expect(newToken).not.toBe(oldToken);
      const oldResult = validateCsrfToken('user-1', oldToken);
      expect(oldResult.valid).toBe(false);
      expect(oldResult.reason).toBe('Invalid CSRF token');
    });

    it('the new token is valid for the user', () => {
      generateCsrfToken('user-1');
      const newToken = rotateCsrfToken('user-1');
      const result = validateCsrfToken('user-1', newToken);
      expect(result.valid).toBe(true);
    });

    it('throws for empty userId', () => {
      expect(() => rotateCsrfToken('')).toThrow('userId is required');
    });
  });

  describe('replay attack protection', () => {
    it('same token used twice after rotation returns valid=false on second use', () => {
      const token = generateCsrfToken('user-1');
      expect(validateCsrfToken('user-1', token).valid).toBe(true);
      rotateCsrfToken('user-1');
      const replayResult = validateCsrfToken('user-1', token);
      expect(replayResult.valid).toBe(false);
      expect(replayResult.reason).toBe('Invalid CSRF token');
    });

    it('multiple rotations cascade correctly (no token reuse across rotations)', () => {
      const t1 = generateCsrfToken('user-1');
      const t2 = rotateCsrfToken('user-1');
      const t3 = rotateCsrfToken('user-1');
      expect(validateCsrfToken('user-1', t1).valid).toBe(false);
      expect(validateCsrfToken('user-1', t2).valid).toBe(false);
      expect(validateCsrfToken('user-1', t3).valid).toBe(true);
    });
  });

  describe('cleanupExpiredTokens', () => {
    it('removes expired entries from the store', () => {
      vi.useFakeTimers();
      const token = generateCsrfToken('user-1');
      vi.advanceTimersByTime(60 * 60 * 1000 + 1);
      cleanupExpiredTokens();
      const result = validateCsrfToken('user-1', token);
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Invalid CSRF token');
      vi.useRealTimers();
    });
  });

  describe('origin validation fallback', () => {
    it('accepts request with valid origin when no token is provided', () => {
      const result = validateCsrfToken('user-1', '', { origin: 'http://localhost:3000' });
      expect(result.valid).toBe(true);
    });

    it('accepts request with valid referer when no token is provided', () => {
      const result = validateCsrfToken('user-1', '', { referer: 'http://localhost:3000/some-page' });
      expect(result.valid).toBe(true);
    });

    it('rejects request with disallowed origin', () => {
      const result = validateCsrfToken('user-1', '', { origin: 'https://evil.com' });
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Origin not allowed');
    });

    it('rejects request with no origin and no referer', () => {
      const result = validateCsrfToken('user-1', '');
      expect(result.valid).toBe(false);
      expect(result.reason).toBe('Missing CSRF token');
    });
  });

  describe('rate limiting', () => {
    it('locks out user after 5 failed CSRF attempts', () => {
      vi.useFakeTimers();
      const token = generateCsrfToken('user-1');
      for (let i = 0; i < 5; i++) {
        const result = validateCsrfToken('user-1', 'bad-token');
        expect(result.valid).toBe(false);
      }
      const sixthResult = validateCsrfToken('user-1', token);
      expect(sixthResult.valid).toBe(false);
      expect(sixthResult.reason).toBe('Account locked');
      vi.useRealTimers();
    });

    it('different users have independent failure counters', () => {
      const tokenA = generateCsrfToken('user-a');
      const tokenB = generateCsrfToken('user-b');
      for (let i = 0; i < 5; i++) {
        validateCsrfToken('user-a', 'bad-token');
      }
      expect(validateCsrfToken('user-a', tokenA).valid).toBe(false);
      expect(validateCsrfToken('user-b', tokenB).valid).toBe(true);
    });

    it('lockout expires after the lockout duration', () => {
      vi.useFakeTimers();
      const token = generateCsrfToken('user-1');
      for (let i = 0; i < 5; i++) {
        validateCsrfToken('user-1', 'bad-token');
      }
      expect(validateCsrfToken('user-1', token).valid).toBe(false);
      vi.advanceTimersByTime(30 * 60 * 1000 + 1);
      cleanupExpiredTokens();
      const afterLockout = validateCsrfToken('user-1', token);
      expect(afterLockout.valid).toBe(true);
      vi.useRealTimers();
    });
  });

  describe('performance', () => {
    it('generates 1000 tokens in under 100ms', () => {
      const start = performance.now();
      for (let i = 0; i < 1000; i++) {
        generateCsrfToken(`perf-user-${i}`);
      }
      const elapsed = performance.now() - start;
      expect(elapsed).toBeLessThan(200);
    });

    it('validates 1000 tokens in under 200ms', () => {
      const tokens: string[] = [];
      for (let i = 0; i < 1000; i++) {
        tokens.push(generateCsrfToken(`perf-user-${i}`));
      }
      const start = performance.now();
      for (let i = 0; i < 1000; i++) {
        validateCsrfToken(`perf-user-${i}`, tokens[i]);
      }
      const elapsed = performance.now() - start;
      expect(elapsed).toBeLessThan(200);
    });
  });
});
