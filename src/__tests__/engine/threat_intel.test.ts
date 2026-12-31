import { createRequire } from 'module';
import { afterEach, describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const threatIntel = require('../../core/engine/threat_intel.js');
const workerThreatIntel = require('../../../packages/worker/core/scanner/threat_intel.js');

describe('threat intel provider', () => {
  afterEach(() => {
    threatIntel.clearDynamicIntel();
  });

  it('keeps seed IOC checks offline-compatible', () => {
    const result = threatIntel.checkUrl('https://sfrclak.com/payload.js');

    expect(result.blocked).toBe(true);
    expect(result.severity).toBe('CRITICAL');
    expect(result.source).toBe('seed');
  });

  it('prefers dynamic domain IOCs over the static seed list', () => {
    threatIntel.setDynamicIntel([
      {
        type: 'domain',
        value: 'fresh-c2.example',
        severity: 'HIGH',
        campaign: 'Fresh Cloud Feed',
        confidence: 0.91,
        source: 'supabase'
      }
    ]);

    const result = threatIntel.checkDomain('https://fresh-c2.example/exfil');

    expect(result.blocked).toBe(true);
    expect(result.severity).toBe('HIGH');
    expect(result.campaign).toBe('Fresh Cloud Feed');
    expect(result.confidence).toBe(0.91);
  });

  it('supports dynamic URL pattern IOCs', () => {
    threatIntel.setDynamicIntel([
      {
        type: 'url_pattern',
        value: '/dropper/[a-z0-9]{8}\\.js$',
        severity: 'CRITICAL',
        campaign: 'Dropper Pattern',
      }
    ]);

    const result = threatIntel.checkUrl('https://cdn.example/dropper/abc12345.js');

    expect(result.blocked).toBe(true);
    expect(result.severity).toBe('CRITICAL');
    expect(result.campaign).toBe('Dropper Pattern');
  });

  it('ignores expired dynamic IOCs', () => {
    threatIntel.setDynamicIntel([
      {
        type: 'domain',
        value: 'expired.example',
        severity: 'CRITICAL',
        expiresAt: '2020-01-01T00:00:00.000Z',
      }
    ]);

    expect(threatIntel.checkDomain('expired.example').blocked).toBe(false);
  });

  it('loads normalized indicators from intelligence_events metadata', () => {
    threatIntel.loadFromIntelligenceEvents([
      {
        category: 'IOC_DOMAIN',
        pattern: 'event-c2.example',
        confidence: 0.88,
        origin: 'worker',
        metadata: {
          severity: 'HIGH',
          campaign: 'Event Feed',
          description: 'Loaded from telemetry table.'
        }
      }
    ]);

    const result = threatIntel.checkUrl('https://event-c2.example/a');

    expect(result.blocked).toBe(true);
    expect(result.campaign).toBe('Event Feed');
    expect(result.source).toBe('worker');
  });

  it('keeps worker and app threat intel contracts aligned', () => {
    workerThreatIntel.clearDynamicIntel();
    workerThreatIntel.setDynamicIntel([
      {
        type: 'domain',
        value: 'worker-feed.example',
        severity: 'HIGH',
        campaign: 'Worker Feed',
      }
    ]);

    const workerResult = workerThreatIntel.checkUrl('https://worker-feed.example/x');

    expect(workerResult.blocked).toBe(true);
    expect(workerResult.campaign).toBe('Worker Feed');
    expect(typeof workerThreatIntel.loadFromIntelligenceEvents).toBe('function');
    workerThreatIntel.clearDynamicIntel();
  });
});
