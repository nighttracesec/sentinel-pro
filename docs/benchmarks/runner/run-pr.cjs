'use strict';

/**
 * Track 4 — Sentinel PR Attack Benchmark runner.
 *
 * Corre los 3 motores sobre el corpus de PRs (pr-corpus.cjs) y reporta las métricas
 * SIN mezclar niveles (regla de oro del track):
 *   - PR-level recall    : PRs maliciosos bloqueados / PRs maliciosos
 *   - Benign FPR         : PRs benignos bloqueados / PRs benignos
 *   - Signal-level recall: archivos maliciosos con >=1 hallazgo / archivos maliciosos
 *   - Determinism        : mismo PR, mismo commit, mismo input -> mismo verdict
 *   - Severity calibration (Cloud): banda impactScore vs severidad ground truth
 *   - Latency por PR (mediana/p95/p99)
 *
 * Decisiones de flag por motor (documentadas en sentinel-pr-benchmark.md):
 *   Cloud  -> finalizeVerdict agregado -> verdict === 'BLOCK'
 *   CLI    -> cualquier finding severity HIGH/CRITICAL en el PR
 *   Oracle -> scanPRFiles -> state === 'BLOCK'
 *
 * Usage: node run-pr.cjs [--out FILE]
 */

const fs = require('fs');
const path = require('path');
const { runEngine, normalizeAlert } = require('./engines.cjs');
const { summarizeLatencies } = require('./metric-lib.cjs');
const { buildCorpus } = require('./pr-corpus.cjs');

const RESULTS_DIR = path.resolve(__dirname, '..', 'results');
const args = process.argv.slice(2);
const outIdx = args.indexOf('--out');
const OUT = outIdx !== -1 ? args[outIdx + 1] : null;

const cloud = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'index.js'));

const SEV_BAND = { critical: 80, high: 60, medium: 40 };
function band(impact) {
  if (impact >= 80) return 'critical';
  if (impact >= 60) return 'high';
  if (impact >= 40) return 'medium';
  return 'low';
}

async function scanCloudPR(files) {
  const t0 = Date.now();
  const allAlerts = [];
  const perFile = {};
  for (const f of files) {
    const scan = await cloud.scanFile(f.name, f.content, null, { mode: 'local' });
    const alerts = scan.rawAlerts || scan.alerts || [];
    perFile[f.name] = alerts.length;
    allAlerts.push(...alerts);
  }
  const final = cloud.finalizeVerdict({ alerts: allAlerts, mode: 'REPO' }, [], 'balanced');
  return {
    ms: Date.now() - t0,
    verdict: final.verdict,
    impactScore: final.impactScore,
    decisionConfidence: final.decisionConfidence,
    perFile,
  };
}

async function scanCLIPR(files) {
  const t0 = Date.now();
  const perFile = {};
  let highSev = false;
  let any = false;
  for (const f of files) {
    const r = await runEngine('cli', f.name, f.content);
    perFile[f.name] = r.alerts.length;
    if (r.alerts.length) any = true;
    for (const a of r.alerts) {
      const sev = String(a.severity || '').toUpperCase();
      if (sev === 'HIGH' || sev === 'CRITICAL') highSev = true;
    }
  }
  return { ms: Date.now() - t0, flagged: highSev, anyFinding: any, perFile };
}

async function scanOraclePR(files) {
  const t0 = Date.now();
  const prFiles = files.map(f => ({
    filename: f.name,
    status: 'added',
    additions: f.content.split('\n').length,
    deletions: 0,
    patch: f.content,
    contents_url: '',
  }));
  const oracle = require('C:/Users/sleyt/sentinel-oracle/dist/scanner/index.js');
  const res = await oracle.scanPRFiles(prFiles);
  return {
    ms: Date.now() - t0,
    state: res.state,
    riskScore: res.riskScore,
    findings: (res.findings || []).length,
    perFile: {},
  };
}

async function main() {
  const prs = buildCorpus();
  const malicious = prs.filter(p => p.label === 'malicious');
  const benign = prs.filter(p => p.label === 'benign');
  console.log(`corpus: ${prs.length} PRs (${malicious.length} malicious, ${benign.length} benign)`);

  const agg = { cloud: { flagged: [], blocked: 0 }, cli: { flagged: 0, any: 0 }, oracle: { blocked: 0 } };
  const sig = { cloud: { files: 0, hit: 0 }, cli: { files: 0, hit: 0 }, oracle: { files: 0, hit: 0 } };
  const lat = { cloud: [], cli: [], oracle: [] };
  const severity = { n: 0, exact: 0, bandOk: 0 };
  let determinismDisagree = 0;
  const detail = [];

  for (let i = 0; i < prs.length; i++) {
    const p = prs[i];

    // Cloud: PR-level (aggregated verdict) + signal-level (per-file findings)
    const c1 = await scanCloudPR(p.files);
    const c2 = await scanCloudPR(p.files);
    if ((c1.verdict === 'BLOCK') !== (c2.verdict === 'BLOCK')) determinismDisagree++;
    lat.cloud.push(c1.ms);
    const cBlocked = c1.verdict === 'BLOCK';
    agg.cloud.blocked += cBlocked ? 1 : 0;
    if (cBlocked) agg.cloud.flagged.push(p.id);
    if (p.label === 'malicious') {
      for (const f of p.files) {
        sig.cloud.files++;
        if (c1.perFile[f.name] > 0) sig.cloud.hit++;
      }
      const b = band(c1.impactScore);
      severity.n++;
      if (b === p.severity) severity.exact++;
      if ([p.severity, b].sort().join() === [p.severity, b].sort().join() && Math.abs(SEV_BAND[p.severity] - c1.impactScore) <= 20) severity.bandOk++;
    }

    // CLI
    const cl = await scanCLIPR(p.files);
    lat.cli.push(cl.ms);
    if (cl.flagged) agg.cli.flagged++;
    if (cl.anyFinding) agg.cli.any++;
    if (p.label === 'malicious') {
      for (const f of p.files) {
        sig.cli.files++;
        if (cl.perFile[f.name] > 0) sig.cli.hit++;
      }
    }

    // Oracle
    const or = await scanOraclePR(p.files);
    lat.oracle.push(or.ms);
    if (or.state === 'BLOCK') agg.oracle.blocked++;
    if (p.label === 'malicious') {
      // per-file signal via single-file scans
      for (const f of p.files) {
        sig.oracle.files++;
        const single = await runEngine('oracle', f.name, f.content);
        if (single.alerts.length) sig.oracle.hit++;
      }
    }

    detail.push({ id: p.id, label: p.label, severity: p.severity, composite: p.composite, cloud: { verdict: c1.verdict, impact: c1.impactScore }, cli: { flagged: cl.flagged }, oracle: { state: or.state } });
    if ((i + 1) % 25 === 0) console.log(`  scanned ${i + 1}/${prs.length}`);
  }

  const det = detail;
  const malIds = new Set(malicious.map(p => p.id));
  const cloudBlockedBenign = det.filter(d => !malIds.has(d.id) && d.cloud.verdict === 'BLOCK').length;
  const cliFlaggedBenign = det.filter(d => !malIds.has(d.id) && d.cli.flagged).length;
  const oracleBlockedBenign = det.filter(d => !malIds.has(d.id) && d.oracle.state === 'BLOCK').length;

  const summary = {
    corpus: { total: prs.length, malicious: malicious.length, benign: benign.length },
    prLevel: {
      cloud: { recallPct: (agg.cloud.blocked / malicious.length) * 100, blocked: agg.cloud.blocked, total: malicious.length, benignFprPct: (cloudBlockedBenign / benign.length) * 100, benignBlocked: cloudBlockedBenign },
      cli: { recallPct: (agg.cli.flagged / malicious.length) * 100, flagged: agg.cli.flagged, total: malicious.length, benignFprPct: (cliFlaggedBenign / benign.length) * 100, benignBlocked: cliFlaggedBenign },
      oracle: { recallPct: (agg.oracle.blocked / malicious.length) * 100, blocked: agg.oracle.blocked, total: malicious.length, benignFprPct: (oracleBlockedBenign / benign.length) * 100, benignBlocked: oracleBlockedBenign },
    },
    signalLevel: {
      cloud: { recallPct: sigRecall(sig.cloud), files: sig.cloud.files, hit: sig.cloud.hit },
      cli: { recallPct: sigRecall(sig.cli), files: sig.cli.files, hit: sig.cli.hit },
      oracle: { recallPct: sigRecall(sig.oracle), files: sig.oracle.files, hit: sig.oracle.hit },
    },
    severityCalibration: { n: severity.n, exact: severity.exact, exactPct: (severity.exact / severity.n) * 100 },
    determinism: { disagreementPRs: determinismDisagree, total: prs.length, deterministicPct: ((prs.length - determinismDisagree) / prs.length) * 100 },
    latency: {
      cloud: summarizeLatencies(lat.cloud),
      cli: summarizeLatencies(lat.cli),
      oracle: summarizeLatencies(lat.oracle),
    },
  };

  const result = {
    benchmark: 'sentinel-pr-attack',
    track: 4,
    corpusSource: 'pr-corpus.cjs (deterministic synthetic) + docs/product/benchmark-v2-baseline.md signal catalog',
    groundTruth: 'per-signal (file -> technique) and per-PR (label malicious/benign + severity)',
    engines: { cloud: 'packages/worker/core/scanner/index.js', cli: 'sentinel-cli dist/core/lite/lite_scanner.js', oracle: 'sentinel-oracle dist/scanner/index.js', offline: true },
    metrics: summary,
    detail,
    generatedAt: new Date().toISOString(),
    generatedBy: 'docs/benchmarks/runner/run-pr.cjs',
  };

  const outFile = OUT || path.join(RESULTS_DIR, `pr-attack-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
  fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
  console.log(`\nwrote ${outFile}`);

  console.log('\n=== PR-level ===');
  console.log(`cloud  recall=${summary.prLevel.cloud.recallPct.toFixed(1)}% (${agg.cloud.blocked}/${malicious.length}) benignFPR=${summary.prLevel.cloud.benignFprPct.toFixed(1)}% (${summary.prLevel.cloud.benignBlocked}/${benign.length})`);
  console.log(`cli    recall=${summary.prLevel.cli.recallPct.toFixed(1)}% (${agg.cli.flagged}/${malicious.length}) benignFPR=${summary.prLevel.cli.benignFprPct.toFixed(1)}% (${summary.prLevel.cli.benignBlocked}/${benign.length})`);
  console.log(`oracle recall=${summary.prLevel.oracle.recallPct.toFixed(1)}% (${agg.oracle.blocked}/${malicious.length}) benignFPR=${summary.prLevel.oracle.benignFprPct.toFixed(1)}% (${summary.prLevel.oracle.benignBlocked}/${benign.length})`);
  console.log('\n=== signal-level recall ===');
  console.log(`cloud  ${sigRecall(sig.cloud).toFixed(1)}% (${sig.cloud.hit}/${sig.cloud.files})`);
  console.log(`cli    ${sigRecall(sig.cli).toFixed(1)}% (${sig.cli.hit}/${sig.cli.files})`);
  console.log(`oracle ${sigRecall(sig.oracle).toFixed(1)}% (${sig.oracle.hit}/${sig.oracle.files})`);
  console.log(`\nseverity exact=${severity.exact}/${severity.n} (${(severity.exact / severity.n * 100).toFixed(1)}%) determinism=${summary.determinism.deterministicPct.toFixed(1)}%`);
}

function countMaliciousFlagged(flaggedIds, prs) {
  return prs.filter(p => p.label === 'malicious' && flaggedIds.includes(p.id)).length;
}

const sigRecall = (s) => (s.hit / s.files) * 100;

main().catch(e => {
  console.error(e);
  process.exit(1);
});
