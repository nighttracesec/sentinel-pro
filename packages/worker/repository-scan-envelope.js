/**
 * Public result envelope for a hosted repository scan (P0-7).
 *
 * This is the ONLY shape a hosted caller receives. It must match the local
 * provider envelope field-for-field and must never expose scanner internals
 * (private modules, rule implementations, file contents).
 *
 * `coverageKnown` stays false until the engine actually reports parsed-file
 * counters. It is never asserted true to make the product look better.
 */

const SIGNAL_FIELDS = [
  'id',
  'ruleId',
  'rule_id',
  'detector',
  'engine',
  'severity',
  'category',
  'file',
  'path',
  'line',
  'lineNumber',
  'message',
  'title',
  'evidence',
];

function toPublicSignal(raw) {
  if (!raw || typeof raw !== 'object') return { value: raw };
  const out = {};
  for (const key of SIGNAL_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(raw, key)) out[key] = raw[key];
  }
  return out;
}

export function buildRepositoryScanEnvelope({ scanId, scanResults }) {
  const results = scanResults && typeof scanResults === 'object' ? scanResults : {};
  const rawAlerts = Array.isArray(results.rawAlerts) ? results.rawAlerts : [];
  const coverageKnown = results.coverageKnown === true;

  return {
    scanId,
    status: 'COMPLETED',
    engine: {
      revision: results.engineRevision ?? results.scannerVersion ?? null,
      hash: results.engineHash ?? null,
    },
    executionComplete: results.executionComplete !== false,
    coverageKnown,
    coverageUnknown: !coverageKnown,
    filesScanned: typeof results.filesScanned === 'number' ? results.filesScanned : null,
    filesFailed: typeof results.filesFailed === 'number' ? results.filesFailed : 0,
    alertsSeen: typeof results.threats === 'number' ? results.threats : rawAlerts.length,
    alertsEnrichFailed:
      typeof results.alertsEnrichFailed === 'number' ? results.alertsEnrichFailed : 0,
    signals: rawAlerts.map(toPublicSignal),
  };
}
