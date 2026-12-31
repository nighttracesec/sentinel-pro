import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildRepositoryScanEnvelope } from './repository-scan-envelope.js';

test('envelope exposes only public fields and strips internals', () => {
  const env = buildRepositoryScanEnvelope({
    scanId: 's1',
    scanResults: {
      filesScanned: 10,
      filesFailed: 1,
      threats: 2,
      alertsEnrichFailed: 0,
      scannerVersion: 'v9',
      engineHash: 'h',
      rawAlerts: [
        {
          id: 1,
          severity: 'HIGH',
          category: 'X',
          file: 'a',
          line: 3,
          message: 'm',
          secretInternal: 'LEAK',
        },
      ],
      internalPath: '/private/engine',
      ruleImpl: () => {},
    },
  });

  assert.equal(env.scanId, 's1');
  assert.equal(env.engine.revision, 'v9');
  assert.equal(env.engine.hash, 'h');
  assert.equal(env.filesScanned, 10);
  assert.equal(env.filesFailed, 1);
  assert.equal(env.alertsSeen, 2);
  assert.equal(env.coverageKnown, false);
  assert.equal(env.coverageUnknown, true);
  assert.equal(env.executionComplete, true);
  assert.equal(env.signals.length, 1);
  assert.equal(env.signals[0].severity, 'HIGH');
  assert.equal('secretInternal' in env.signals[0], false);

  const json = JSON.stringify(env);
  assert.equal(json.includes('private/engine'), false);
  assert.equal(json.includes('LEAK'), false);
});

test('coverageKnown is only true when the engine reports it', () => {
  assert.equal(buildRepositoryScanEnvelope({ scanId: 's', scanResults: { coverageKnown: true } }).coverageKnown, true);
  assert.equal(buildRepositoryScanEnvelope({ scanId: 's', scanResults: {} }).coverageKnown, false);
});

test('handles missing results', () => {
  const env = buildRepositoryScanEnvelope({ scanId: 's', scanResults: null });
  assert.equal(env.filesScanned, null);
  assert.deepEqual(env.signals, []);
  assert.equal(env.alertsSeen, 0);
});
