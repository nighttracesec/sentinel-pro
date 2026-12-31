'use strict';
const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');
const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

// Read previous result to find what was detected before
const prevResult = JSON.parse(fs.readFileSync('C:/Users/sleyt/sentinel-cloud/docs/benchmarks/results/npm-2026-08-19T16-40-30-113Z.json', 'utf8'));

// Collect all malicious package keys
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
    } catch (e) {}
  }
}

(async () => {
  let flagged = 0, missed = 0;
  const newlyMissed = [];
  for (const pkg of pkgs) {
    const key = `${pkg.name}@${pkg.version}`;
    let pkgFlagged = false;
    for (const [fp, code] of pkg.files) {
      const filename = path.basename(fp) || 'file';
      try {
        const r = await runEngine('cloud', filename, code);
        if (r.alerts && r.alerts.length) { pkgFlagged = true; break; }
      } catch (e) {}
    }
    if (pkgFlagged) flagged++;
    else {
      missed++;
      // Check what kind of code this package has
      const codeSnippet = pkg.files[0]?.[1]?.substring(0, 200) || '';
      if (codeSnippet.includes('child_process') || codeSnippet.includes('exec') || codeSnippet.includes('spawn') || codeSnippet.includes('require(')) {
        newlyMissed.push({ key, snippet: codeSnippet.substring(0, 100) });
      }
    }
  }
  console.log('Flagged:', flagged, '/ Missed:', missed, '/ Recall:', (flagged/(flagged+missed)*100).toFixed(1) + '%');
  console.log('\nMissed packages with exec/child_process patterns:');
  for (const p of newlyMissed) {
    console.log(' ', p.key, ':', p.snippet);
  }
})();
