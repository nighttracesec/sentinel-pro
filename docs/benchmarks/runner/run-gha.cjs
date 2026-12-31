'use strict';

/**
 * Track 2 — GitHub Actions Workflows Security
 * Reproduces the corpus of Fares/Gamage/Baudry (arXiv:2601.14455):
 *   corpus: benchmark-corpus/gha/dataset/workflows/* (2,722 workflows, 388 repos)
 *   baseline: benchmark-corpus/gha/results/{coverage_matrix,detection_volume_matrix}.csv
 *
 * Runs Cloud / CLI / Oracle over every workflow file (same corpus, same machine)
 * and emits:
 *   - per-weakness detection counts (findings + distinct workflows)
 *   - rule-level coverage per weakness category
 *   - per-workflow latency statistics (median / p95 / p99)
 * Comparison with the paper's published scanner numbers is done in
 * docs/benchmarks/github-actions-benchmark.md.
 *
 * Usage: node run-gha.cjs [--limit N] [--out FILE]
 */

const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');
const { TAXONOMY, mapWeakness } = require('./weakness-map.cjs');
const { summarizeLatencies } = require('./metric-lib.cjs');

const CORPUS_DIR = 'C:/Users/sleyt/benchmark-corpus/gha/dataset/workflows';
const RESULTS_DIR = path.resolve(__dirname, '..', 'results');

const args = process.argv.slice(2);
const limitIdx = args.indexOf('--limit');
const LIMIT = limitIdx !== -1 ? parseInt(args[limitIdx + 1], 10) : null;
const outIdx = args.indexOf('--out');
const OUT = outIdx !== -1 ? args[outIdx + 1] : null;

const ENGINES = ['cloud', 'cli', 'oracle'];

function reconstructPath(name) {
  const parts = name.split('__');
  if (parts.length >= 2) {
    const rest = parts.slice(2).join('/');
    if (rest) return rest;
  }
  return name;
}

function readCsvRows(file) {
  const text = fs.readFileSync(file, 'utf8');
  return text
    .split(/\r?\n/)
    .filter(Boolean)
    .map(l => l.split(',').map(c => c.trim()));
}

function parseDetectionVolume() {
  const rows = readCsvRows(path.join('C:/Users/sleyt/benchmark-corpus/gha/results', 'detection_volume_matrix.csv'));
  const header = rows[0];
  const out = {};
  for (const row of rows.slice(1)) {
    const tool = row[0];
    out[tool] = {};
    header.slice(1).forEach((cat, i) => {
      const m = /^(\d+)\s*\((\d+)\)$/.exec(row[i + 1] || '');
      out[tool][cat] = m ? { findings: +m[1], workflows: +m[2] } : { findings: 0, workflows: 0 };
    });
  }
  return out;
}

function parseCoverage() {
  const rows = readCsvRows(path.join('C:/Users/sleyt/benchmark-corpus/gha/results', 'coverage_matrix.csv'));
  const header = rows[0];
  const out = {};
  for (const row of rows.slice(1)) {
    const tool = row[0];
    out[tool] = {};
    header.slice(1).forEach((cat, i) => {
      out[tool][cat] = row[i + 1] === '1';
    });
  }
  return out;
}

async function main() {
  const files = fs
    .readdirSync(CORPUS_DIR)
    .filter(f => /\.(ya?ml)$/i.test(f))
    .sort();

  const selected = LIMIT ? files.slice(0, LIMIT) : files;
  console.log(`corpus: ${selected.length} workflows (limit=${LIMIT || 'all'})`);

  const perEngine = {};
  for (const eng of ENGINES) {
    perEngine[eng] = {
      counts: {},
      workflowsAffected: {},
      latencies: [],
      ruleCoverage: {},
      alertTypes: {},
      filesScanned: 0,
      filesWithAlerts: 0,
      errors: 0,
    };
    for (const cat of TAXONOMY) {
      perEngine[eng].counts[cat] = 0;
      perEngine[eng].workflowsAffected[cat] = 0;
      perEngine[eng].ruleCoverage[cat] = false;
    }
    perEngine[eng].counts.other = 0;
    perEngine[eng].workflowsAffected.other = 0;
  }

  const fileResults = [];
  const started = Date.now();

  for (let i = 0; i < selected.length; i++) {
    const name = selected[i];
    const filePath = path.join(CORPUS_DIR, name);
    let content;
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch {
      continue;
    }
    const presentedPath = reconstructPath(name);

    const row = { workflow: name, presentedPath };
    for (const eng of ENGINES) {
      const P = perEngine[eng];
      try {
        const r = await runEngine(eng, presentedPath, content);
        P.latencies.push(r.ms);
        P.filesScanned++;
        row[eng] = { ms: +r.ms.toFixed(2), alerts: r.alerts.length, verdict: r.verdict };
        if (r.alerts.length > 0) P.filesWithAlerts++;

        const seenCat = new Set();
        const seenTypes = new Set();
        for (const raw of r.alerts) {
          let alert = raw;
          if (eng === 'cloud') alert = { id: raw.type, subcode: null, type: raw.type, severity: raw.riskLevel };
          else if (eng === 'cli') alert = { id: raw.type, subcode: raw.subcode, type: raw.type, severity: raw.severity };
          const cat = mapWeakness(eng, alert) || 'other';
          seenCat.add(cat);
          P.counts[cat]++;
          const tkey = (raw.subcode || raw.type || raw.findingId || 'unknown');
          seenTypes.add(tkey);
        }
        for (const t of seenTypes) P.alertTypes[t] = (P.alertTypes[t] || 0) + 1;
        for (const cat of seenCat) P.workflowsAffected[cat]++;
      } catch (e) {
        P.errors++;
        row[eng] = { error: e.message };
      }
    }
    fileResults.push(row);
    if ((i + 1) % 200 === 0) {
      console.log(`  ${i + 1}/${selected.length} elapsed=${((Date.now() - started) / 1000).toFixed(1)}s`);
    }
  }

  // Rule-level coverage: a category is "covered" if >=1 alert of that category fired
  const engineSummaries = {};
  for (const eng of ENGINES) {
    const P = perEngine[eng];
    const ruleCoverage = {};
    for (const cat of TAXONOMY) ruleCoverage[cat] = P.counts[cat] > 0;
    ruleCoverage.other = P.counts.other > 0;

    const topRuleTypes = Object.entries(P.alertTypes)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 40)
      .map(([rule, count]) => ({ rule, count }));

    engineSummaries[eng] = {
      filesScanned: P.filesScanned,
      filesWithAlerts: P.filesWithAlerts,
      filesWithAlertsPct: P.filesScanned ? +((P.filesWithAlerts / P.filesScanned) * 100).toFixed(2) : 0,
      totalFindings: Object.values(P.counts).reduce((a, b) => a + b, 0),
      errors: P.errors,
      findings: P.counts,
      workflowsAffected: P.workflowsAffected,
      ruleCoverage,
      latencyMs: summarizeLatencies(P.latencies),
      topRuleTypes,
    };
  }

  const result = {
    benchmark: 'github-actions-security',
    track: 2,
    sourcePaper: 'Fares, Gamage, Baudry — Unpacking Security Scanners for GitHub Actions Workflows (arXiv:2601.14455v2)',
    corpus: {
      source: 'https://github.com/Madjda32-del/github-actions-security',
      directory: CORPUS_DIR,
      workflowsInRepo: 2722,
      workflowsScanned: selected.length,
      limit: LIMIT,
      note: 'Workflow files enumerated from dataset/workflows/, original paths reconstructed from file names (org_repo__path__name).',
    },
    hardware: { os: 'win32', node: process.version, cpu: process.env.PROCESSOR_IDENTIFIER || 'n/a', arch: process.arch },
    engines: {
      cloud: 'packages/worker/core/scanner/index.js',
      cli: 'sentinel-cli dist/core/lite/lite_scanner.js',
      oracle: 'sentinel-oracle dist/scanner/index.js',
      offline: true,
      notes: {
        oracle: 'SENTINEL_TARBALL_SCAN=0 and SENTINEL_CONTENT_INTEL=0 forced; only deterministic rules path (scanPRFiles) measured.',
      },
    },
    paperBaseline: {
      coverage: parseCoverage(),
      detectionVolume: parseDetectionVolume(),
    },
    results: engineSummaries,
    perFile: fileResults,
    generatedAt: new Date().toISOString(),
    generatedBy: 'docs/benchmarks/runner/run-gha.cjs',
  };

  const outFile = OUT || path.join(RESULTS_DIR, `gha-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
  fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
  console.log(`\nwrote ${outFile}`);

  console.log('\n=== findings per engine (count / workflows) ===');
  for (const eng of ENGINES) {
    const s = engineSummaries[eng];
    console.log(`\n[${eng}] files=${s.filesWithAlerts}/${s.filesScanned} findings=${s.totalFindings}`);
    const parts = TAXONOMY.map(c => `${c}:${s.findings[c]}(${s.workflowsAffected[c]})`);
    parts.push(`other:${s.findings.other}`);
    console.log('  ' + parts.join(' '));
    console.log(`  latency median=${s.latencyMs.medianMs}ms p95=${s.latencyMs.p95Ms}ms p99=${s.latencyMs.p99Ms}ms`);
  }
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
