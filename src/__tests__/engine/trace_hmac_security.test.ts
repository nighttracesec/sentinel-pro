import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import crypto from 'crypto';

// eslint-disable-next-line @typescript-eslint/no-require-imports
const RiskOrchestrator = require('../../core/engine/risk_orchestrator');

describe('RiskOrchestrator trace HMAC key security (TL-04)', () => {
  const origEnv = { ...process.env };
  const setNodeEnv = (value: string) => { (process.env as Record<string, string | undefined>).NODE_ENV = value; };

  beforeEach(() => {
    delete process.env.SENTINEL_TRACE_HMAC_KEY;
    delete process.env.SENTINEL_TRACE_SALT;
    setNodeEnv('test');
  });

  afterEach(() => {
    process.env = { ...origEnv };
  });

  it('throws in production when no HMAC key is configured', () => {
    setNodeEnv('production');
    expect(() => RiskOrchestrator._generateTrace('fp-1', 'user-1')).toThrow(/FATAL/);
  });

  it('rejects default s3cr3t_s4lt or low-entropy secrets in production', () => {
    setNodeEnv('production');
    process.env.SENTINEL_TRACE_HMAC_KEY = 's3cr3t_s4lt';
    expect(() => RiskOrchestrator._generateTrace('fp-1', 'user-1')).toThrow(/FATAL/);

    process.env.SENTINEL_TRACE_HMAC_KEY = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    expect(() => RiskOrchestrator._generateTrace('fp-1', 'user-1')).toThrow(/FATAL/);
  });

  it('accepts high-entropy CSPRNG key in production', () => {
    setNodeEnv('production');
    process.env.SENTINEL_TRACE_HMAC_KEY = crypto.randomBytes(32).toString('hex');
    const trace = RiskOrchestrator._generateTrace('fp-1', 'user-1');
    expect(trace).toMatch(/^[0-9a-f]{16}$/);
  });

  it('supports SENTINEL_TRACE_SALT as backward-compatible alias', () => {
    setNodeEnv('production');
    process.env.SENTINEL_TRACE_SALT = crypto.randomBytes(32).toString('hex');
    const trace = RiskOrchestrator._generateTrace('fp-1', 'user-1');
    expect(trace).toMatch(/^[0-9a-f]{16}$/);
  });

  it('generates ephemeral CSPRNG key in non-production when unset', () => {
    setNodeEnv('development');
    const key1 = RiskOrchestrator.resolveTraceHmacKey();
    const key2 = RiskOrchestrator.resolveTraceHmacKey();
    expect(key1).toMatch(/^[0-9a-f]{64}$/);
    expect(key1).toBe(key2);
    expect(key1).not.toBe('s3cr3t_s4lt');
  });
});
