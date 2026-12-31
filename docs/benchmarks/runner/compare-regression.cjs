'use strict';

/**
 * Diagnostic: Compare committed vs uncommitted isCapabilityChainFP behavior
 * to find exactly which packages are lost by the behavioral heuristic filters.
 */

const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');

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

async function main() {
  const malicious = loadMalicious();
  console.log(`Scanning ${malicious.length} packages...`);
  
  const lost = [];
  for (let i = 0; i < malicious.length; i++) {
    const p = malicious[i];
    let flagged = false;
    let alertTypes = [];
    for (const [filePath, code] of p.files) {
      const filename = path.basename(filePath) || 'file';
      try {
        const r = await runEngine('cloud', filename, code);
        if (r.alerts && r.alerts.length) {
          flagged = true;
          alertTypes = r.alerts.map(a => `${a.type}:${a.riskLevel}`);
          break;
        }
      } catch (e) {
        // error scanning - treat as missed
      }
    }
    if (!flagged) {
      lost.push({ name: p.name, version: p.version, files: p.files.length });
    }
    if ((i + 1) % 100 === 0) console.log(`  ${i + 1}/${malicious.length} scanned`);
  }
  
  console.log(`\nLost packages: ${lost.length}`);
  for (const l of lost) {
    console.log(`  ${l.name}@${l.version} (${l.files} files)`);
  }
}

main().catch(e => { console.error(e); process.exit(1); });
