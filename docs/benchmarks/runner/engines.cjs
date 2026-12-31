'use strict';

/**
 * Benchmark engine loader — runs the three Sentinel products locally as
 * black-box scanners so the same corpus/metrics can be applied to each.
 *
 * Cloud  -> packages/worker/core/scanner/index.js   (production worker engine)
 * CLI    -> sentinel-cli dist/core/lite/lite_scanner (LiteScanner, deterministic)
 * Oracle -> sentinel-oracle dist/scanner/index.js   (scanPRFiles, AI/network disabled)
 *
 * Oracle is forced offline-deterministic:
 *   SENTINEL_TARBALL_SCAN=0  disables registry tarball fetch/match.
 *   SENTINEL_CONTENT_INTEL=0 disables the persistent SQLite store.
 * No LLM or network is used by any engine during these runs.
 */

const path = require('path');

const CLOUD_INDEX = path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'index.js');
const CLI_LITE = 'C:/Users/sleyt/sentinel-cli/dist/core/lite/lite_scanner.js';
const ORACLE_SCANNER = 'C:/Users/sleyt/sentinel-oracle/dist/scanner/index.js';

process.env.SENTINEL_TARBALL_SCAN = '0';
process.env.SENTINEL_CONTENT_INTEL = '0';

const cloud = require(CLOUD_INDEX);
const { LiteScanner } = require(CLI_LITE);
const oracle = require(ORACLE_SCANNER);

const cliScanner = new LiteScanner();

function toPRFile(filename, content) {
  const lines = content.split('\n');
  return {
    filename,
    status: 'added',
    additions: lines.length,
    deletions: 0,
    patch: content,
    contents_url: '',
  };
}

/**
 * Run one engine over a single file.
 * @returns {Promise<{ms:number, alerts:any[], verdict?:string, extra:object}>}
 */
async function runEngine(name, filename, content) {
  const t0 = process.hrtime.bigint();
  let alerts = [];
  let verdict;
  let extra = {};

  if (name === 'cloud') {
    const scan = await cloud.scanFile(filename, content, null, { mode: 'local' });
    const final = cloud.finalizeVerdict(scan, [], 'balanced');
    alerts = final.alerts || [];
    verdict = final.verdict;
    extra = {
      impactScore: final.impactScore,
      decisionConfidence: final.decisionConfidence,
      riskScore: final.riskScore,
    };
  } else if (name === 'cli') {
    const out = cliScanner.scanFileContent(filename, content);
    alerts = out.findings || [];
    extra = {
      entropyScore: out.entropyScore,
      sizeAnomaly: out.sizeAnomaly,
    };
  } else if (name === 'oracle') {
    const out = await oracle.scanPRFiles([toPRFile(filename, content)]);
    alerts = out.findings || [];
    verdict = out.state;
    extra = {
      riskScore: out.riskScore,
      critical: out.critical,
      high: out.high,
      medium: out.medium,
      low: out.low,
      stateReasons: out.stateReasons,
    };
  }

  const t1 = process.hrtime.bigint();
  return { ms: Number(t1 - t0) / 1e6, alerts, verdict, extra };
}

/**
 * Normalize an engine alert to a common shape for scoring.
 * Keeps engine-specific fields alongside.
 */
function normalizeAlert(engine, alert) {
  if (engine === 'cloud') {
    return {
      id: alert.type || null,
      severity: typeof alert.riskLevel === 'number' ? alert.riskLevel : parseSeverity(alert.riskLevel),
      classification: alert.classification || null,
      intent: alert.intent || null,
      line: alert.line_number || null,
    };
  }
  if (engine === 'cli') {
    return {
      id: alert.ruleId || alert.code || alert.type || null,
      severity: parseSeverity(alert.severity),
      classification: alert.category || null,
      intent: alert.behavior || null,
      line: alert.line || null,
    };
  }
  // oracle
  return {
    id: alert.findingId || alert.code || null,
    severity: parseSeverity(alert.severity),
    classification: alert.category || null,
    intent: null,
    line: alert.line || null,
  };
}

function parseSeverity(s) {
  if (s == null) return null;
  if (typeof s === 'number') return s;
  const str = String(s).toLowerCase();
  if (str.includes('critical')) return 10;
  if (str.includes('high')) return 8;
  if (str.includes('medium')) return 5;
  if (str.includes('low')) return 2;
  return null;
}

module.exports = { runEngine, normalizeAlert, toPRFile };
