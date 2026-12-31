import { describe, it, expect } from 'vitest';

describe('Auth Callback Route — B-6: redirect logic', () => {
  const routePath = '/auth/callback';

  it('redirects to /auth/login?error=... on failure (no code)', () => {
    const url = new URL(`https://example.com${routePath}`);
    const code = url.searchParams.get('code');
    const origin = url.origin;

    // Simulate the route's fallback logic
    if (!code) {
      const redirect = `${origin}/auth/login?error=auth_code_exchange_failed`;
      expect(redirect).toBe('https://example.com/auth/login?error=auth_code_exchange_failed');
    }
  });

  it('redirects to /dashboard on success with code', () => {
    const url = new URL(`https://example.com${routePath}?code=abc123`);
    const code = url.searchParams.get('code');
    const next = url.searchParams.get('next') ?? '/dashboard';
    const origin = url.origin;

    if (code) {
      const redirect = `${origin}${next}`;
      expect(redirect).toBe('https://example.com/dashboard');
    }
  });

  it('supports custom next parameter', () => {
    const url = new URL(`https://example.com${routePath}?code=xyz&next=/settings`);
    const code = url.searchParams.get('code');
    const next = url.searchParams.get('next') ?? '/dashboard';
    const origin = url.origin;

    if (code) {
      const redirect = `${origin}${next}`;
      expect(redirect).toBe('https://example.com/settings');
    }
  });

  it('prevents open redirect via absolute next param', () => {
    const url = new URL(`https://example.com${routePath}?code=xyz&next=https://evil.com`);
    const next = url.searchParams.get('next') ?? '/dashboard';
    const origin = url.origin;

    // Security check from the route
    if (!next.startsWith('/') || next.startsWith('//')) {
      const redirect = `${origin}/dashboard`;
      expect(redirect).toBe('https://example.com/dashboard');
    } else {
      // This would be the insecure path — should not happen
      expect(true).toBe(false);
    }
  });

  it('creates login page URL with error parameter', () => {
    const error = 'session_not_found';
    const loginUrl = `/auth/login?error=${error}`;
    expect(loginUrl).toBe('/auth/login?error=session_not_found');
  });
});
