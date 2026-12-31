'use strict';

/**
 * Track 1 — OWASP Benchmark v1.2 (Java, 2,740 test cases)
 *
 * Corpus: OWASP-Benchmark/BenchmarkJava (HEAD), sparse checkout of
 *         src/main/java/org/owasp/benchmark/testcode/ + expectedresults-1.2.csv
 * Ground truth: expectedresults-1.2.csv (test name, category, real vuln, cwe)
 *
 * Methodology (matches the OWASP Benchmark scoring scheme):
 *   - Each test file is one test case with exactly one intentional CWE.
 *   - A case is TP if vulnerable (realVuln=true) and the engine flags the file.
 *   - FP if benign (realVuln=false) and the engine flags it.
 *   - OWASP Benchmark Score = (TPR - FPR) * 100 (Youden index, 0..100).
 *   - Sentinel emits no CWE tags, so matching is file-level, not CWE-level.
 *   - Categories the engine cannot analyze are reported separately
 *     (supported / unsupported) and never turned into artificial findings.
 *
 * Usage: node run-owasp.cjs [--limit N] [--out FILE]
 */

const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');
const { confusionMetrics } = require('./metric-lib.cjs');

const TESTCODE = 'C:/Users/sleyt/benchmark-corpus/owasp/src/main/java/org/owasp/benchmark/testcode';
const EXPECTED = 'C:/Users/sleyt/benchmark-corpus/owasp/expectedresults-1.2.csv';
const RESULTS_DIR = path.resolve(__dirname, '..', 'results');

const args = process.argv.slice(2);
const limitIdx = args.indexOf('--limit');
const LIMIT = limitIdx !== -1 ? parseInt(args[limitIdx + 1], 10) : null;
const outIdx = args.indexOf('--out');
const OUT = outIdx !== -1 ? args[outIdx + 1] : null;

const CATEGORY_NAMES = {
  pathtraver: 'Path Traversal',
  hash: 'Weak Hashing',
  crypto: 'Weak Cryptography',
  cmdi: 'Command Injection',
  sqli: 'SQL Injection',
  weakrand: 'Weak Randomness',
  xpath: 'XPath Injection',
  trustbound: 'Trust Boundary',
  ldapi: 'LDAP Injection',
  xss: 'XSS',
  securecookie: 'Secure Cookie',
};

function loadGroundTruth() {
  const text = fs.readFileSync(EXPECTED, 'utf8');
  const gt = new Map();
  for (const line of text.split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const c = line.split(',');
    if (c.length < 4) continue;
    gt.set(c[0].trim(), { category: c[1].trim(), vulnerable: c[2].trim() === 'true', cwe: c[3].trim() });
  }
  return gt;
}

async function main() {
  const gt = loadGroundTruth();
  const files = fs
    .readdirSync(TESTCODE)
    .filter(f => /^BenchmarkTest\d+\.java$/.test(f))
    .sort();
  const selected = LIMIT ? files.slice(0, LIMIT) : files;
  console.log(`corpus: ${selected.length} test cases (limit=${LIMIT || 'all'})`);

  const ENGINES = ['cloud', 'cli', 'oracle'];
  const perEngine = {};
  for (const eng of ENGINES) {
    perEngine[eng] = { cases: {}, flagged: [], latencies: [] };
  }

  const caseRows = [];
  for (let i = 0; i < selected.length; i++) {
    const name = selected[i];
    const meta = gt.get(name.replace('.java', ''));
    const content = fs.readFileSync(path.join(TESTCODE, name), 'utf8');
    const row = { test: name, category: meta ? meta.category : '?', vulnerable: meta ? meta.vulnerable : null };

    for (const eng of ENGINES) {
      const P = perEngine[eng];
      let flagged = false;
      try {
        const r = await runEngine(eng, name, content);
        P.latencies.push(r.ms);
        flagged = r.alerts.length > 0;
      } catch (e) {
        flagged = false;
      }
      P.cases[name] = { flagged };
      row[eng] = { flagged, alerts: P.cases[name].flagged ? 'Y' : 'N' };
      if (flagged) P.flagged.push(name);
    }
    caseRows.push(row);
    if ((i + 1) % 500 === 0) console.log(`  ${i + 1}/${selected.length}`);
  }

  const summary = {};
  for (const eng of ENGINES) {
    const byCat = {};
    for (const name of selected) {
      const meta = gt.get(name.replace('.java', ''));
      const cat = meta ? meta.category : 'unknown';
      const vulnerable = meta ? meta.vulnerable : false;
      const flagged = perEngine[eng].cases[name].flagged;
      byCat[cat] = byCat[cat] || { tp: 0, fp: 0, fn: 0, tn: 0, total: 0 };
      byCat[cat].total++;
      if (vulnerable && flagged) byCat[cat].tp++;
      else if (!vulnerable && flagged) byCat[cat].fp++;
      else if (vulnerable && !flagged) byCat[cat].fn++;
      else byCat[cat].tn++;
    }
    const rows = [];
    let agg = { tp: 0, fp: 0, fn: 0, tn: 0 };
    for (const [cat, c] of Object.entries(byCat).sort((a, b) => a[0].localeCompare(b[0]))) {
      for (const k of ['tp', 'fp', 'fn', 'tn']) agg[k] += c[k];
      const m = confusionMetrics(c);
      rows.push({ category: cat, categoryName: CATEGORY_NAMES[cat] || cat, total: c.total, ...m });
    }
    const aggMetrics = confusionMetrics(agg);
    summary[eng] = {
      aggregated: { total: selected.length, ...aggMetrics },
      perCategory: rows,
      supportedCategories: rows.filter(r => r.tp + r.fp > 0).map(r => r.category),
      flaggedCases: perEngine[eng].flagged.length,
    };
  }

  const result = {
    benchmark: 'owasp-benchmark',
    track: 1,
    corpusVersion: 'v1.2 (BenchmarkJava HEAD, 2,740 test cases)',
    groundTruth: 'expectedresults-1.2.csv (test name, category, real vulnerability, cwe)',
    methodology:
      'File-level scoring: each test case is one file with one intentional CWE. TP=vulnerable case flagged, FP=benign case flagged. OWASP Benchmark Score = (TPR-FPR)*100. Sentinel emits no CWE tags, so CWE-level matching is not possible (documented limitation). Unsupported categories are reported but not converted to artificial findings.',
    casesScanned: selected.length,
    limit: LIMIT,
    engines: {
      cloud: 'packages/worker/core/scanner/index.js',
      cli: 'sentinel-cli dist/core/lite/lite_scanner.js',
      oracle: 'sentinel-oracle dist/scanner/index.js',
      offline: true,
    },
    hardware: { os: 'win32', node: process.version, arch: process.arch },
    results: summary,
    generatedAt: new Date().toISOString(),
    generatedBy: 'docs/benchmarks/runner/run-owasp.cjs',
  };

  const outFile = OUT || path.join(RESULTS_DIR, `owasp-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
  fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
  console.log(`\nwrote ${outFile}`);

  for (const eng of ENGINES) {
    const s = summary[eng];
    console.log(
      `\n[${eng}] flagged=${s.flaggedCases}/${selected.length} score=${s.aggregated.benchmarkScore} recall=${s.aggregated.recall} precision=${s.aggregated.precision} f1=${s.aggregated.f1}`,
    );
  }
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
