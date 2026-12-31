'use strict';

const fs = require('fs');
const path = require('path');

const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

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
      } catch (e) {}
    }
  }
  return pkgs.sort((a, b) => `${a.name}/${a.version}`.localeCompare(`${b.name}/${b.version}`));
}

async function scanWithCurrentEngine(pkg) {
  const { scanFile } = require('../../../packages/worker/core/scanner/index');
  let flagged = false;
  let alertInfo = null;
  for (const [fp, code] of pkg.files) {
    const fn = path.basename(fp) || 'file';
    try {
      const r = await scanFile(fn, code);
      if (r.alerts && r.alerts.length > 0) {
        flagged = true;
        alertInfo = { file: fn, type: r.alerts[0].type, sev: r.alerts[0].riskLevel, count: r.alerts.length };
        break;
      }
    } catch (e) {
      // error = missed
    }
  }
  return { flagged, alertInfo };
}

async function main() {
  const malicious = loadMalicious();
  console.log(`Scanning ${malicious.length} packages with BEHAVIORAL heuristic filters...`);
  
  const results = [];
  for (let i = 0; i < malicious.length; i++) {
    const p = malicious[i];
    const r = await scanWithCurrentEngine(p);
    results.push({ pkg: `${p.name}@${p.version}`, ...r });
    if ((i + 1) % 100 === 0) console.log(`  ${i + 1}/${malicious.length}`);
  }
  
  const flagged = results.filter(r => r.flagged);
  const missed = results.filter(r => !r.flagged);
  
  console.log(`\nFlagged: ${flagged.length}, Missed: ${missed.length}`);
  console.log(`\nMissed packages:`);
  for (const m of missed) console.log(`  ${m.pkg}`);
  
  fs.writeFileSync('scratch/missed-behavioral.json', JSON.stringify(missed.map(m => m.pkg).sort(), null, 2));
}

main().catch(e => { console.error(e); process.exit(1); });
