'use strict';

const fs = require('fs');
const path = require('path');

// Load the scanner module fresh (current working directory)
const scannerPath = path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'index.js');
// Delete from cache to force fresh load
delete require.cache[require.resolve(scannerPath)];
delete require.cache[require.resolve(path.resolve(path.dirname(scannerPath), 'capability_graph.js'))];

const scanner = require(scannerPath);
const { runEngine } = require('./engines.cjs');

const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

const LOST = [
  ['cssyx', '5.0.2', 'jquery.main.js'],
  ['my-gh', '8.0.1', 'jQuery.min.js'],
];

async function main() {
  for (const [name, version, expectedFile] of LOST) {
    const vdir = path.join(LABEL_BASE, name, version);
    const f = path.join(vdir, `${name}-${version}-analysis.json`);
    const j = JSON.parse(fs.readFileSync(f, 'utf8'));
    const files = Object.entries(j.malicious_code || {});
    
    for (const [filePath, code] of files) {
      const fn = path.basename(filePath);
      console.log(`\n=== ${name}@${version} / ${fn} ===`);
      console.log(`Content length: ${code.length}`);
      
      // Method 1: Direct scanFile call (no finalizeVerdict)
      try {
        const result = await scanner.scanFile(fn, code);
        console.log(`[scanFile] alerts: ${result.alerts.length}`);
        for (const a of result.alerts) {
          console.log(`  ${a.type} sev=${a.riskLevel} evidence=${JSON.stringify(a.evidence || [])}`);
        }
      } catch (e) {
        console.log(`[scanFile] ERROR: ${e.message}`);
      }
      
      // Method 2: Through runEngine (with finalizeVerdict)
      try {
        const r = await runEngine('cloud', fn, code);
        console.log(`[runEngine] alerts: ${r.alerts.length}`);
        for (const a of r.alerts) {
          console.log(`  ${a.type || a.ruleId} sev=${a.riskLevel || a.severity}`);
        }
      } catch (e) {
        console.log(`[runEngine] ERROR: ${e.message}`);
      }
    }
  }
}

main().catch(e => { console.error(e); process.exit(1); });
