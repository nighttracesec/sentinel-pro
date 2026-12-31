'use strict';

const fs = require('fs');
const path = require('path');
const { scanFile } = require('../../../packages/worker/core/scanner/index');

const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

const LOST = [
  ['discord-vilao', '1.0.0', 'main.js'],
  ['cssyx', '5.0.2', 'jquery.main.js'],
  ['my-gh', '8.0.1', 'jQuery.min.js'],
  ['object-load', '1.0.0', 'index.js'],
  ['path-core', '1.2.9', 'Index.js'],
  ['fetch-string', '1.0.0', 'index.js'],
];

async function main() {
  for (const [name, version, filename] of LOST) {
    const vdir = path.join(LABEL_BASE, name, version);
    if (!fs.existsSync(vdir)) { console.log(`${name}@${version}: NOT FOUND`); continue; }
    const f = path.join(vdir, `${name}-${version}-analysis.json`);
    if (!fs.existsSync(f)) { console.log(`${name}@${version}: JSON NOT FOUND`); continue; }
    const j = JSON.parse(fs.readFileSync(f, 'utf8'));
    const files = Object.entries(j.malicious_code || {});
    
    for (const [filePath, code] of files) {
      const fn = path.basename(filePath);
      console.log(`\n=== ${name}@${version} / ${fn} (${code.length} chars) ===`);
      console.log(`Content preview: ${code.substring(0, 200)}`);
      try {
        const result = await scanFile(fn, code);
        console.log(`Alerts: ${result.alerts.length}`);
        for (const a of result.alerts) {
          console.log(`  ${a.type} sev=${a.riskLevel} evidence=${JSON.stringify(a.evidence || [])}`);
        }
      } catch (e) {
        console.log(`ERROR: ${e.message}`);
        console.log(e.stack);
      }
    }
  }
}

main().catch(e => { console.error(e); process.exit(1); });
