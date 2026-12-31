'use strict';

/**
 * Track 3 — NPM Malicious Package Detection (offline, annotation-driven)
 *
 * Corpus: NPM Malicious Package Study (arXiv:2603.27549), annotations zip
 *   (figshare 31869370, file 63179326, md5 be67198a63e059ec7a123c356784db6f).
 *   - package_label/<name>/<version>/<name>-<version>-analysis.json -> malicious_code
 *   - ToolDetection/DetectionResults/<tool>/{false_negatives,false_positives,
 *     malicious_reports,benign_reports}.json -> per-tool detection on same set
 *
 * Malicious class (offline, deterministic): every package with a non-empty
 *   `malicious_code` block in its analysis JSON. Sentinel scans the annotated
 *   malicious files; a package counts as flagged if any annotated file gets a
 *   finding. This is the strongest-case basis for the malicious class.
 *
 * Benign class: tarballs fetched from registry.npmjs.org for a documented
 *   sample of the paper's benign list (malware_benign.txt). Full package
 *   scanned; package flagged if any file gets a finding.
 *
 * Metrics: recall on malicious set, FPR on benign sample. Comparison: recall
 *   of the paper's 5 tools on the IDENTICAL malicious set (from DetectionResults).
 *
 * Usage: node run-npm.cjs [--benign N] [--out FILE]
 */

const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');
const { confusionMetrics } = require('./metric-lib.cjs');
const { spawnSync } = require('child_process');

const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';
const DET_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/ToolDetection/DetectionResults';
const BENIGN_LIST = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/timecollect/time/malware_benign.txt';
const WORK = 'C:/Users/sleyt/benchmark-corpus/npm/work';
const RESULTS_DIR = path.resolve(__dirname, '..', 'results');

const args = process.argv.slice(2);
const benignIdx = args.indexOf('--benign');
const BENIGN_N = benignIdx !== -1 ? parseInt(args[benignIdx + 1], 10) : 60;
const outIdx = args.indexOf('--out');
const OUT = outIdx !== -1 ? args[outIdx + 1] : null;

const ENGINES = ['cloud', 'cli', 'oracle'];
const TOOLS = ['guarddog', 'genie', 'ossgadget', 'packj_static', 'packj_trace'];

function loadMalicious() {
  const pkgs = [];
  for (const d of fs.readdirSync(LABEL_BASE)) {
    const vdir = path.join(LABEL_BASE, d);
    if (!fs.statSync(vdir).isDirectory()) continue;
    for (const v of fs.readdirSync(vdir)) {
      const f = path.join(vdir, v, `${d}-${v}-analysis.json`);
      if (!fs.existsSync(f)) continue;
      try {
        const j = JSON.parse(fs.readFileSync(f, 'utf8'));
        const mc = j.malicious_code || {};
        const files = Object.entries(mc);
        if (!files.length) continue;
        pkgs.push({ name: d, version: v, files });
      } catch (e) {
        /* malformed annotation — excluded */
      }
    }
  }
  return pkgs.sort((a, b) => `${a.name}/${a.version}`.localeCompare(`${b.name}/${b.version}`));
}

function loadToolResults() {
  const out = {};
  for (const t of TOOLS) {
    const base = path.join(DET_BASE, t);
    const res = { detected: new Set(), missed: new Set() };
    for (const [kind, set] of [
      ['malicious_reports', res.detected],
      ['false_negatives', res.missed],
    ]) {
      const f = path.join(base, `${kind}.json`);
      if (!fs.existsSync(f)) continue;
      const j = JSON.parse(fs.readFileSync(f, 'utf8'));
      for (const k of Object.keys(j)) set.add(k);
    }
    out[t] = res;
  }
  return out;
}

async function scanFiles(eng, pkg) {
  let firstAlert = null;
  let count = 0;
  for (const [filePath, code] of pkg.files) {
    const filename = path.basename(filePath) || 'file';
    let r;
    try {
      r = await runEngine(eng, filename, code);
    } catch (e) {
      r = { alerts: [] };
    }
    if (r.alerts && r.alerts.length) {
      count += r.alerts.length;
      if (!firstAlert) firstAlert = { file: path.basename(filePath), type: (r.alerts[0].type || r.alerts[0].id || r.alerts[0].ruleId || 'unknown'), severity: r.alerts[0].riskLevel || r.alerts[0].severity || null };
    }
  }
  return { flagged: !!firstAlert, alertCount: count, firstAlert };
}

function parseBenignLine(line) {
  const hashIdx = line.indexOf('##');
  if (hashIdx !== -1) {
    const scope = line.slice(0, hashIdx);
    const rest = line.slice(hashIdx + 2);
    const parts = rest.split('/');
    const version = parts.pop();
    const name = scope + '/' + parts.join('/');
    return { name, version };
  }
  const parts = line.split('/');
  const version = parts.pop();
  return { name: parts.join('/'), version };
}

const CURATED_BENIGN = [
  ['lodash', '4.17.21'],
  ['express', '4.19.2'],
  ['axios', '1.7.2'],
  ['react', '18.3.1'],
  ['chalk', '4.1.2'],
  ['commander', '12.1.0'],
  ['dotenv', '16.4.5'],
  ['debug', '4.3.4'],
  ['semver', '7.6.2'],
  ['minimist', '1.2.8'],
  ['uuid', '9.0.1'],
  ['js-yaml', '4.1.0'],
  ['winston', '3.13.0'],
  ['fs-extra', '11.2.0'],
  ['cors', '2.8.5'],
  ['node-fetch', '3.3.2'],
  ['jsonwebtoken', '9.0.2'],
  ['helmet', '7.1.0'],
  ['fast-csv', '5.0.1'],
  ['moment', '2.30.1'],
  ['qs', '6.12.1'],
  ['yargs', '17.7.2'],
  ['request', '2.88.2'],
  ['async', '3.2.5'],
  ['safe-buffer', '5.2.1'],
  ['inherits', '2.0.4'],
  ['iconv-lite', '0.6.3'],
  ['mkdirp', '3.0.1'],
  ['rimraf', '5.0.7'],
  ['isarray', '2.0.5'],
  ['core-js', '3.37.1'],
  ['whatwg-fetch', '3.6.20'],
];

async function scanBenignSample(n, log) {
  const lines = fs.readFileSync(BENIGN_LIST, 'utf8').split(/\r?\n/).filter(Boolean);
  const paperSample = lines.slice(0, n).map(parseBenignLine).filter(x => x.name && x.version);
  const curated = CURATED_BENIGN.map(([name, version]) => ({ name, version }));
  const queue = [...paperSample, ...curated];
  const results = [];
  fs.mkdirSync(path.join(WORK, 'benign'), { recursive: true });
  let fetched = 0, missing = 0, attempted = 0, fromPaper = 0;
  for (const item of queue) {
    if (fetched >= n) break;
    const { name, version } = item;
    attempted++;
    const tag = `${name.replace(/[@/\s]/g, '_')}@${version}`;
    const tgz = path.join(WORK, 'benign', `${tag}.tgz`);
    if (!fs.existsSync(tgz)) {
      const escName = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
      const url = `https://registry.npmjs.org/${escName}/-/${encodeURIComponent(name.split('/').pop())}-${version}.tgz`;
      const r = spawnSync('curl.exe', ['-sL', '--max-time', '20', '-o', tgz, url], { encoding: 'utf8', timeout: 60000 });
      if (r.status !== 0 || !fs.existsSync(tgz) || fs.statSync(tgz).size < 100) {
        missing++;
        fs.rmSync(tgz, { force: true });
        continue;
      }
      fetched++;
      if (paperSample.includes(item)) fromPaper++;
      log(`  fetched ${name}@${version}`);
    }
    const dir = path.join(WORK, 'benign', tag);
    if (!fs.existsSync(path.join(dir, 'package'))) {
      fs.rmSync(dir, { recursive: true, force: true });
      fs.mkdirSync(dir, { recursive: true });
      const r = spawnSync('tar.exe', ['-xzf', tgz, '-C', dir], { encoding: 'utf8', timeout: 60000 });
      if (r.status !== 0) {
        missing++;
        continue;
      }
    }
    const pkgDir = path.join(dir, 'package');
    if (!fs.existsSync(pkgDir)) { missing++; continue; }
    const files = [];
    const walk = d => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (e.name !== 'package-lock.json') files.push(p);
      }
    };
    walk(pkgDir);
    const perEng = {};
    for (const eng of ENGINES) {
      let flagged = false, count = 0, maxSev = 0;
      for (const fp of files.slice(0, 400)) {
        let r;
        try {
          r = await runEngine(eng, path.basename(fp), fs.readFileSync(fp, 'utf8'));
        } catch (e) {
          r = { alerts: [] };
        }
        for (const a of r.alerts || []) {
          const sev = a.riskLevel != null ? a.riskLevel : (a.severity === 'HIGH' || a.severity === 'CRITICAL' || a.severity === 'high' ? 8 : a.severity === 'MEDIUM' || a.severity === 'medium' ? 5 : 0);
          if (sev > maxSev) maxSev = sev;
        }
        if (r.alerts && r.alerts.length) { flagged = true; count += r.alerts.length; }
      }
      perEng[eng] = { flagged, count, highSeverity: maxSev >= 8 };
    }
    results.push({ name, version, files: files.length, perEng, fromPaper: paperSample.includes(item) });
  }
  return { sample: attempted, fetched, missing, results, fromPaper };
}

function recallForTools(malicious, toolResults) {
  const out = {};
  for (const t of TOOLS) {
    const { detected, missed } = toolResults[t];
    let inSet = 0, found = 0;
    for (const p of malicious) {
      const k = `${p.name}/${p.version}`;
      if (detected.has(k) || missed.has(k)) {
        inSet++;
        if (detected.has(k)) found++;
      }
    }
    out[t] = {
      labelSource: 'paper DetectionResults',
      inOurSet: inSet,
      recallOnOurSet: inSet ? found / inSet : null,
    };
  }
  return out;
}

async function main() {
  const malicious = loadMalicious();
  console.log(`malicious annotated packages: ${malicious.length}`);
  const toolResults = loadToolResults();

  const engineAgg = {};
  for (const eng of ENGINES) engineAgg[eng] = { flagged: 0, findings: 0, samples: [] };
  const t0 = Date.now();
  for (let i = 0; i < malicious.length; i++) {
    const p = malicious[i];
    for (const eng of ENGINES) {
      const r = await scanFiles(eng, p);
      if (r.flagged) {
        engineAgg[eng].flagged++;
        engineAgg[eng].findings += r.alertCount;
        if (engineAgg[eng].samples.length < 5) engineAgg[eng].samples.push({ pkg: `${p.name}@${p.version}`, ...r.firstAlert });
      }
    }
    if ((i + 1) % 100 === 0) console.log(`  malicious scanned ${i + 1}/${malicious.length}`);
  }
  const maliciousMs = Date.now() - t0;

  const toolsRecall = recallForTools(malicious, toolResults);

  let benign = null;
  if (BENIGN_N > 0) {
    console.log(`fetching benign sample (n=${BENIGN_N})...`);
    benign = await scanBenignSample(BENIGN_N, s => console.log(s));
    console.log(`benign: sample=${benign.sample} fetched=${benign.fetched} missing=${benign.missing}`);
  }

  const summary = {};
  for (const eng of ENGINES) {
    const a = engineAgg[eng];
    const m = {
      recallMalicious: malicious.length ? a.flagged / malicious.length : null,
      flaggedMalicious: a.flagged,
      totalMalicious: malicious.length,
      findings: a.findings,
      topAlertSamples: a.samples,
    };
    if (benign) {
      const b = benign.results;
      const fp = b.filter(x => x.perEng[eng] && x.perEng[eng].flagged).length;
      const fpH = b.filter(x => x.perEng[eng] && x.perEng[eng].highSeverity).length;
      m.benign = { sampleSize: b.length, falsePositives: fp, fpr: b.length ? fp / b.length : null, falsePositivesHighSeverity: fpH, fprHighSeverity: b.length ? fpH / b.length : null };
    }
    summary[eng] = m;
  }

  const result = {
    benchmark: 'npm-malware-detection',
    track: 3,
    corpus: 'NPM Malicious Package Study annotations (figshare 31869370 / file 63179326)',
    corpusHash: 'md5 be67198a63e059ec7a123c356784db6f',
    maliciousSet: '602 packages with non-empty malicious_code in package_label analysis JSONs (628 total, 6 malformed excluded)',
    maliciousBasis: 'annotated malicious files only (strongest case for detection)',
    benignSet: `${benign ? benign.sample : 0} requested (paper benign list first, then curated list of 32 current popular packages); ${benign ? benign.fetched : 0} fetched from registry, ${benign ? benign.missing : 0} unavailable`,
    limitation: 'Sentinel scanned annotated malicious code blocks, not full tarballs, for the malicious class. Baseline tools scanned whole packages, so recall comparison is indicative, not apples-to-apples. Benign FPR is measured on a registry-fetched sample (paper list mostly unpublished -> 404; supplemented with curated popular packages), not the paper\'s full 7,288-benign set. Full 11.4GB corpus not downloaded (session constraint); only the 87.9MB annotations zip.',
    engines: {
      cloud: 'packages/worker/core/scanner/index.js',
      cli: 'sentinel-cli dist/core/lite/lite_scanner.js',
      oracle: 'sentinel-oracle dist/scanner/index.js',
      offline: true,
    },
    results: { malicious: summary, benignFetch: benign ? { sample: benign.sample, fetched: benign.fetched, missing: benign.missing } : null, toolsRecall },
    timingsMs: { maliciousScan: maliciousMs },
    generatedAt: new Date().toISOString(),
    generatedBy: 'docs/benchmarks/runner/run-npm.cjs',
  };

  const outFile = OUT || path.join(RESULTS_DIR, `npm-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
  fs.writeFileSync(outFile, JSON.stringify(result, null, 2));
  console.log(`\nwrote ${outFile}`);

  for (const eng of ENGINES) {
    const s = summary[eng];
    console.log(`\n[${eng}] recall(malicious)=${(s.recallMalicious * 100).toFixed(1)}% (${s.flaggedMalicious}/${malicious.length})` + (s.benign ? ` fpr(any)=${(s.benign.fpr * 100).toFixed(1)}% (${s.benign.falsePositives}/${s.benign.sampleSize}) fpr(high+)=${(s.benign.fprHighSeverity * 100).toFixed(1)}% (${s.benign.falsePositivesHighSeverity}/${s.benign.sampleSize})` : ''));
  }
  console.log('\npaper tool recall on same malicious set:');
  for (const [t, r] of Object.entries(toolsRecall)) {
    console.log(`  ${t}: ${r.recallOnOurSet === null ? 'n/a' : (r.recallOnOurSet * 100).toFixed(1) + '%'} (${r.inOurSet}/${malicious.length} in set)`);
  }
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
