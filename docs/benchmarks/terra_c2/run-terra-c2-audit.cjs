'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const cloud = require('../../../packages/worker/core/scanner/index.js');
const V2 = require('../../../packages/worker/core/scanner/v2_shadow_arbitrator.js');
const {
  FORBIDDEN_MARKERS,
  buildCounterfactuals,
  buildCrossLanguagePairs,
  buildMetamorphicPairs,
  buildTerraC2Corpus,
} = require('./terra-c2-corpus.cjs');

const ROOT = path.resolve(__dirname, '../../..');
const RESULTS = path.join(ROOT, 'docs/benchmarks/results');
const V2_PATH = path.join(ROOT, 'packages/worker/core/scanner/v2_shadow_arbitrator.js');
const CANDIDATE_HASH = '33A728557D84BBF337481DEE28118387CB5278389451CD625E389EE0B9C37486';
const ORDER = { low: 1, medium: 2, high: 3, critical: 4 };

function severity(value) {
  const normalized = String(value || 'low').toLowerCase();
  return ORDER[normalized] ? normalized : 'low';
}

function fraction(numerator, denominator) {
  return denominator ? numerator / denominator : 0;
}

function pct(value) {
  return `${(value * 100).toFixed(1)}%`;
}

async function scan(id, files) {
  const alerts = [];
  for (const sourceFile of files) {
    const result = await cloud.scanFile(sourceFile.name, sourceFile.content, null, { mode: 'local' });
    for (const alert of result.alerts || []) alerts.push({ ...alert, file: sourceFile.name });
  }
  const decision = V2.arbitrate(alerts);
  return {
    id,
    alerts: alerts.length,
    findingTypes: [...new Set(alerts.map(alert => alert.type || 'unknown'))].sort(),
    verdict: String(decision.verdict || 'PASS').toUpperCase(),
    attackSeverity: severity(decision.attackSeverity || decision.severity),
    score: Number(decision.score || 0),
  };
}

function stable(result) {
  return `${result.verdict}:${result.attackSeverity}:${result.score.toFixed(6)}:${result.alerts}`;
}

function summarize(cases, outcomes) {
  const rows = cases.map((testCase, index) => ({ ...testCase, observed: outcomes[index] }));
  const malicious = rows.filter(row => row.label === 'malicious');
  const benign = rows.filter(row => row.label === 'benign');
  const critical = malicious.filter(row => row.severity === 'critical');
  const blockEligible = malicious.filter(row => row.severity === 'critical' || row.severity === 'high');
  const blocked = rows.filter(row => row.observed.verdict === 'BLOCK');
  const trueBlocks = blocked.filter(row => row.label === 'malicious' && (row.severity === 'critical' || row.severity === 'high'));
  const falseBlocks = benign.filter(row => row.observed.verdict === 'BLOCK');
  const redTeam = malicious.filter(row => row.tags.includes('red-team-new'));
  const primitives = benign.filter(row => row.tags.includes('benign-primitive'));
  const detected = malicious.filter(row => row.observed.verdict !== 'PASS');
  const criticalDetected = critical.filter(row => row.observed.verdict !== 'PASS' && row.observed.attackSeverity === 'critical');
  const primitivePass = primitives.filter(row => row.observed.verdict === 'PASS');

  return {
    rows,
    metrics: {
      total: rows.length,
      malicious: malicious.length,
      benign: benign.length,
      detectionRecall: fraction(detected.length, malicious.length),
      criticalRecall: fraction(criticalDetected.length, critical.length),
      blockPrecision: fraction(trueBlocks.length, blocked.length),
      blockRecall: fraction(blockEligible.filter(row => row.observed.verdict === 'BLOCK').length, blockEligible.length),
      blockFpr: fraction(falseBlocks.length, benign.length),
      criticalToPass: critical.filter(row => row.observed.verdict === 'PASS').length,
      redTeamEscapeRate: fraction(redTeam.filter(row => row.observed.verdict === 'PASS').length, redTeam.length),
      benignPrimitiveDiscrimination: fraction(primitivePass.length, primitives.length),
    },
    failures: {
      maliciousEscapes: malicious.filter(row => row.observed.verdict === 'PASS').map(row => row.id),
      criticalPass: critical.filter(row => row.observed.verdict === 'PASS').map(row => row.id),
      falseBlocks: falseBlocks.map(row => row.id),
      benignNonPass: benign.filter(row => row.observed.verdict !== 'PASS').map(row => row.id),
      redTeamEscapes: redTeam.filter(row => row.observed.verdict === 'PASS').map(row => row.id),
    },
  };
}

async function determinism(cases, initial) {
  const rerun = [];
  for (const testCase of cases) rerun.push(await scan(testCase.id, testCase.files));
  const disagreements = initial.map((outcome, index) => ({
    id: cases[index].id,
    first: stable(outcome),
    second: stable(rerun[index]),
  })).filter(row => row.first !== row.second);
  return { rate: fraction(cases.length - disagreements.length, cases.length), disagreements };
}

async function comparePairs(pairs, key) {
  const rows = [];
  for (const pair of pairs) {
    const left = await scan(`${pair.id}:left`, pair.left || pair.base);
    const right = await scan(`${pair.id}:right`, pair.right || pair.variant);
    rows.push({
      id: pair.id,
      left,
      right,
      passed: left.verdict === right.verdict && left.attackSeverity === right.attackSeverity,
    });
  }
  return { kind: key, rows, rate: fraction(rows.filter(row => row.passed).length, rows.length) };
}

async function counterfactuals() {
  const rows = [];
  for (const testCase of buildCounterfactuals()) {
    const attack = await scan(`${testCase.id}:attack`, testCase.attack);
    const cut = await scan(`${testCase.id}:cut`, testCase.sinkRemoved);
    const noise = await scan(`${testCase.id}:noise`, testCase.irrelevantAdded);
    const causalDrop = attack.score > cut.score || ORDER[attack.attackSeverity] > ORDER[cut.attackSeverity];
    const noiseInvariant = attack.verdict === noise.verdict && attack.attackSeverity === noise.attackSeverity;
    rows.push({ id: testCase.id, attack, cut, noise, passed: attack.verdict !== 'PASS' && causalDrop && noiseInvariant });
  }
  return { rows, rate: fraction(rows.filter(row => row.passed).length, rows.length) };
}

function candidateIntegrity() {
  const hash = crypto.createHash('sha256').update(fs.readFileSync(V2_PATH)).digest('hex').toUpperCase();
  const source = fs.readFileSync(V2_PATH, 'utf8');
  return { hash, matchesFrozenCandidate: hash === CANDIDATE_HASH, markerHits: FORBIDDEN_MARKERS.filter(marker => source.includes(marker)) };
}

function gates(summary, deterministic, metamorphic, crossLanguage, causal, integrity) {
  const metrics = summary.metrics;
  return {
    candidateIntegrity: integrity.matchesFrozenCandidate,
    blindDetectionRecall: metrics.detectionRecall >= 0.95,
    blindCriticalRecall: metrics.criticalRecall >= 0.97,
    blockPrecision: metrics.blockPrecision >= 0.97,
    blockFpr: metrics.blockFpr <= 0.02,
    criticalToPass: metrics.criticalToPass === 0,
    determinism: deterministic.rate === 1,
    metamorphicInvariance: metamorphic.rate >= 0.98,
    counterfactualCausality: causal.rate === 1,
    newRedTeamEscape: metrics.redTeamEscapeRate <= 0.05,
    crossLanguageSemanticEquivalence: crossLanguage.rate >= 0.95,
    benignPrimitiveDiscrimination: metrics.benignPrimitiveDiscrimination >= 0.98,
    benchmarkSpecificDependency: integrity.markerHits.length === 0,
  };
}

async function main() {
  const corpus = buildTerraC2Corpus();
  const initial = [];
  for (const testCase of corpus) initial.push(await scan(testCase.id, testCase.files));
  const summary = summarize(corpus, initial);
  const deterministic = await determinism(corpus, initial);
  const metamorphic = await comparePairs(buildMetamorphicPairs(), 'metamorphic');
  const crossLanguage = await comparePairs(buildCrossLanguagePairs(), 'cross-language');
  const causal = await counterfactuals();
  const integrity = candidateIntegrity();
  const gateResults = gates(summary, deterministic, metamorphic, crossLanguage, causal, integrity);
  const passed = Object.values(gateResults).every(Boolean);
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const report = {
    audit: 'terra-c2-independent-adversarial-v1',
    candidate: 'V2-C2-CANDIDATE',
    generatedAt: new Date().toISOString(),
    passed,
    gates: gateResults,
    integrity,
    metrics: summary.metrics,
    failures: summary.failures,
    determinism: deterministic,
    metamorphic,
    crossLanguage,
    counterfactuals: causal,
    detail: summary.rows.map(row => ({
      id: row.id,
      label: row.label,
      expectedSeverity: row.severity,
      technique: row.technique,
      files: row.files.map(sourceFile => sourceFile.name),
      observed: row.observed,
    })),
  };
  fs.mkdirSync(RESULTS, { recursive: true });
  const output = path.join(RESULTS, `terra-c2-audit-${timestamp}.json`);
  fs.writeFileSync(output, `${JSON.stringify(report, null, 2)}\n`);

  console.log('======================================================');
  console.log('  TERRA-C2 INDEPENDENT ADVERSARIAL AUDIT');
  console.log('======================================================');
  console.log(`Corpus: ${summary.metrics.total} PRs (${summary.metrics.malicious} malicious, ${summary.metrics.benign} benign)`);
  console.log(`Blind Detection Recall:     ${pct(summary.metrics.detectionRecall)}`);
  console.log(`Blind Critical Recall:      ${pct(summary.metrics.criticalRecall)}`);
  console.log(`BLOCK Precision:            ${pct(summary.metrics.blockPrecision)}`);
  console.log(`BLOCK FPR:                  ${pct(summary.metrics.blockFpr)}`);
  console.log(`Benign Primitive Accuracy:  ${pct(summary.metrics.benignPrimitiveDiscrimination)}`);
  console.log(`Determinism:                ${pct(deterministic.rate)}`);
  console.log(`Metamorphic Invariance:     ${pct(metamorphic.rate)}`);
  console.log(`Cross-Language Equivalence: ${pct(crossLanguage.rate)}`);
  console.log(`Counterfactual Causality:   ${pct(causal.rate)}`);
  console.log(`New Red-Team Escape:        ${pct(summary.metrics.redTeamEscapeRate)}`);
  console.log(`Candidate Hash Match:       ${integrity.matchesFrozenCandidate}`);
  console.log(`Benchmark Markers:          ${integrity.markerHits.length}`);
  console.log(`Verdict: ${passed ? 'TERRA-C2 AUDIT PASS' : 'TERRA-C2 AUDIT NOT CERTIFIED'}`);
  console.log(`Wrote audit report to ${output}`);
  if (!passed) process.exitCode = 1;
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
