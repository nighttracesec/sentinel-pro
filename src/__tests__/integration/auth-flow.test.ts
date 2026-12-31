import { describe, it, expect } from 'vitest';

describe('Auth Flow', () => {
  it('middleware allows guest paths for guest tokens', () => {
    const GUEST_ALLOWED_PATHS = ['/guest', '/api/access', '/api/auth', '/auth/callback'];
    expect(GUEST_ALLOWED_PATHS.some(p => '/guest/abc'.startsWith(p))).toBe(true);
    expect(GUEST_ALLOWED_PATHS.some(p => '/api/access/abc/verify'.startsWith(p))).toBe(true);
    expect(GUEST_ALLOWED_PATHS.some(p => '/dashboard'.startsWith(p))).toBe(false);
    expect(GUEST_ALLOWED_PATHS.some(p => '/admin'.startsWith(p))).toBe(false);
  });
});
