'use strict';
const { runEngine } = require('./engines.cjs');
const fs = require('fs');
const path = require('path');
const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

const tests = [
  ['ali-in-wlnd-test-1', '0.0.3'],
  ['ionic-icon', '4.7.0'],
  ['color-self', '1.4.0'],
  ['nvt2001-api', '4.0.0'],
  ['useevil', '1.0.0'],
  ['fbthinhdz-api', '1.7.4']
];

(async () => {
  for (const [name, version] of tests) {
    const f = path.join(LABEL_BASE, name, version, name + '-' + version + '-analysis.json');
    if (!fs.existsSync(f)) continue;
    const j = JSON.parse(fs.readFileSync(f, 'utf8'));
    const mc = j.malicious_code || {};
    let anyFlagged = false;
    for (const [fp, code] of Object.entries(mc)) {
      const filename = path.basename(fp) || 'file';
      const scan = await runEngine('cloud', filename, code);
      if (scan.alerts && scan.alerts.length) {
        anyFlagged = true;
        console.log(name + '@' + version + ' (' + filename + '): ' + scan.alerts.length + ' alerts');
        for (const a of scan.alerts.slice(0, 3)) {
          console.log('  ' + a.type + ' risk=' + a.riskLevel + ' evidence=' + JSON.stringify(a.evidence));
        }
        break;
      }
    }
    if (!anyFlagged) {
      console.log(name + '@' + version + ': NO ALERTS');
    }
  }
})();
