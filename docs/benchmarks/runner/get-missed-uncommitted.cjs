'use strict';

const fs = require('fs');
const path = require('path');

// Load both versions for comparison
const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

// Load all malicious packages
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
  return pkgs;
}

async function main() {
  // Import the current (uncommitted) scanner
  const scannerPath = require.resolve('../../../packages/worker/core/scanner/index.js');
  
  // Delete cache to force fresh load
  Object.keys(require.cache).forEach(key => {
    if (key.includes('scanner') || key.includes('capability_graph') || key.includes('engines')) {
      delete require.cache[key];
    }
  });
  
  const scanner = require('../../../packages/worker/core/scanner/index.js');
  
  // Import the committed scanner by temporarily swapping
  // First, run with current code
  const malicious = loadMalicious();
  console.log(`Scanning ${malicious.length} packages...`);
  
  const flagged = new Set();
  const missed = new Set();
  
  for (let i = 0; i < malicious.length; i++) {
    const p = malicious[i];
    const pkgKey = `${p.name}/${p.version}`;
    let pkgFlagged = false;
    
    for (const [filePath, code] of p.files) {
      const filename = path.basename(filePath);
      try {
        const r = await scanner.scanFile(filename, code);
        if (r.alerts && r.alerts.length > 0) {
          pkgFlagged = true;
          break;
        }
      } catch (e) {
        // error = missed
      }
    }
    
    if (pkgFlagged) flagged.add(pkgKey);
    else missed.add(pkgKey);
    
    if ((i + 1) % 100 === 0) console.log(`  ${i + 1}/${malicious.length}`);
  }
  
  console.log(`\nFlagged: ${flagged.size}, Missed: ${missed.size}`);
  console.log(`\nMissed packages (uncommitted code):`);
  for (const m of [...missed].sort()) console.log(`  ${m}`);
  
  // Now save the missed list
  fs.writeFileSync('scratch/missed-uncommitted.json', JSON.stringify([...missed].sort(), null, 2));
  console.log(`\nSaved to scratch/missed-uncommitted.json`);
}

main().catch(e => { console.error(e); process.exit(1); });
