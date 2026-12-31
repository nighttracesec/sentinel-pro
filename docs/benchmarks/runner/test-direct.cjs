'use strict';
const fs = require('fs');
const path = require('path');
const cloud = require('C:/Users/sleyt/sentinel-cloud/packages/worker/core/scanner/index.js');
const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

const tests = [
  ['requestlyx', '1.0.0'],
  ['trin-glob', '1.0.3'],
  ['discord.js-selfbot-v12', '2.0.0'],
];

(async () => {
  for (const [name, version] of tests) {
    const f = path.join(LABEL_BASE, name, version, name + '-' + version + '-analysis.json');
    if (!fs.existsSync(f)) continue;
    const j = JSON.parse(fs.readFileSync(f, 'utf8'));
    const mc = j.malicious_code || {};
    for (const [fp, code] of Object.entries(mc)) {
      const filename = path.basename(fp) || 'file';
      try {
        const scan = await cloud.scanFile(filename, code, null, { mode: 'local' });
        console.log(name + '@' + version + ': ' + scan.alerts.length + ' alerts');
        for (const a of scan.alerts.slice(0, 3)) {
          console.log('  ' + a.type + ' risk=' + a.riskLevel);
        }
      } catch (e) {
        console.log(name + '@' + version + ': ERROR: ' + e.message);
      }
    }
  }
})();
