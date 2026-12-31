'use strict';
const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');
const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

// Check a few specific lost packages
const tests = [
  ['requestlyx', '1.0.0'],
  ['trin-glob', '1.0.3'],
  ['discord.js-selfbot-v12', '2.0.0'],
  ['nx-vaults', '1.0.0'],
  ['req-scopes', '3.4.3'],
];

(async () => {
  for (const [name, version] of tests) {
    const f = path.join(LABEL_BASE, name, version, name + '-' + version + '-analysis.json');
    if (!fs.existsSync(f)) { console.log(name + '@' + version + ': NOT FOUND'); continue; }
    const j = JSON.parse(fs.readFileSync(f, 'utf8'));
    const mc = j.malicious_code || {};
    let totalAlerts = 0;
    for (const [fp, code] of Object.entries(mc)) {
      const filename = path.basename(fp) || 'file';
      const r = await runEngine('cloud', filename, code);
      totalAlerts += (r.alerts || []).length;
      if (r.alerts && r.alerts.length) {
        console.log(name + '@' + version + ' (' + filename + '): ' + r.alerts.length + ' alerts');
        for (const a of r.alerts.slice(0, 3)) {
          console.log('  ' + a.type + ' risk=' + a.riskLevel + ' ev=' + JSON.stringify(a.evidence).substring(0, 100));
        }
      }
    }
    if (totalAlerts === 0) {
      console.log(name + '@' + version + ': NO ALERTS');
    }
  }
})();
