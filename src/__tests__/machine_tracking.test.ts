import { describe, it, expect } from 'vitest';
import {
  normalizeMachineName,
  extractClientIp,
  extractMachineIdentity,
  sanitizeEventFilter,
} from '../lib/machine-tracking';

describe('machine-tracking', () => {
  it('accepts valid machine names and rejects malformed/spoofed values', () => {
    expect(normalizeMachineName('dev-laptop-01')).toBe('dev-laptop-01');
    expect(normalizeMachineName('vps_prod.01')).toBe('vps_prod.01');
    expect(normalizeMachineName('')).toBeNull();
    expect(normalizeMachineName('a')).toBeNull();
    expect(normalizeMachineName('bad; DROP TABLE usage_logs;--')).toBeNull();
    expect(normalizeMachineName('x'.repeat(100))).toBeNull();
  });

  it('extracts client IP safely behind proxies', () => {
    const h1 = new Headers({ 'x-forwarded-for': '203.0.113.10, 10.0.0.1' });
    expect(extractClientIp(h1)).toBe('203.0.113.10');

    const h2 = new Headers({ 'x-real-ip': '198.51.100.42' });
    expect(extractClientIp(h2)).toBe('198.51.100.42');

    expect(extractClientIp(new Headers())).toBe('unknown');
  });

  it('keeps web dashboard requests compatible without x-sentinel-machine-name', () => {
    const res = extractMachineIdentity(new Headers(), { requireMachineName: false });
    expect(res.error).toBeUndefined();
    expect(res.identity).toEqual({
      machineName: 'web-dashboard',
      clientIp: 'unknown',
      module: 'cloud',
    });
  });

  it('rejects external token requests missing x-sentinel-machine-name when required', () => {
    const res = extractMachineIdentity(new Headers(), { requireMachineName: true });
    expect(res.identity).toBeNull();
    expect(res.error).toMatch(/x-sentinel-machine-name/);
  });

  it('sanitizes module names and clamps event history pagination limits', () => {
    const params = new URLSearchParams({
      machine: 'ci-runner-01',
      ip: '203.0.113.5',
      module: 'ORACLE',
      q: 'a'.repeat(200),
      limit: '9999',
    });
    const filter = sanitizeEventFilter(params);
    expect(filter.machineName).toBe('ci-runner-01');
    expect(filter.clientIp).toBe('203.0.113.5');
    expect(filter.module).toBe('oracle');
    expect(filter.search?.length).toBe(120);
    expect(filter.limit).toBe(200);
  });

  it('falls back to cloud for unknown module names', () => {
    const headers = new Headers({
      'x-sentinel-machine-name': 'laptop-01',
      'x-sentinel-module': 'unknown-mod',
    });
    const res = extractMachineIdentity(headers, { requireMachineName: true });
    expect(res.identity?.module).toBe('cloud');
  });
});
