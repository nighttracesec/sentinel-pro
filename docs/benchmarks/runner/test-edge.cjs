'use strict';
const { runEngine } = require('./engines.cjs');
const fs = require('fs');
const path = require('path');
const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

const tests = [
  ['lockself', '2.0.0'],
  ['logoiconic', '1.0.0'],
  ['ladder-text-js', '1.0.0'],
  ['myplaintext', '1.0.2'],
  ['myplaintext', '1.0.3'],
  ['useevil', '1.0.0'],
  ['echarts-www', '6.0.3'],
  ['generate-protocol', '6.0.2'],
  ['my-little-snippet', '1.0.5'],
  ['sell-journey', '1.0.0'],
  ['seller-journey', '1.0.0'],
  ['color-self', '1.4.0'],
  ['nvt2001-api', '4.0.0'],
  ['fbthinhdz-api', '1.7.4'],
  ['nodejs-encrypt-agent', '6.0.2'],
  ['web3-provider-patchers', '1.0.1'],
];

(async () => {
  for (const [name, version] of tests) {
    const f = path.join(LABEL_BASE, name, version, name + '-' + version + '-analysis.json');
    if (!fs.existsSync(f)) { console.log(name + '@' + version + ': FILE NOT FOUND'); continue; }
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
          console.log('  ' + a.type + ' risk=' + a.riskLevel + ' ev=' + JSON.stringify(a.evidence).substring(0, 80));
        }
        break;
      }
    }
    if (!anyFlagged) {
      // Show what we have
      const codes = Object.values(mc);
      const allCode = codes.join('\n');
      const hasObfusc = /_0x|atob|fromCharCode|charCodeAt/.test(allCode);
      const hasExec = /exec\s*\(|execSync|spawn\(|child_process/.test(allCode);
      const hasHttp = /http|fetch|XMLHttpRequest|axios/.test(allCode);
      const hasEval = /eval\s*\(/.test(allCode);
      console.log(name + '@' + version + ': NO ALERTS (obfusc=' + hasObfusc + ' exec=' + hasExec + ' http=' + hasHttp + ' eval=' + hasEval + ')');
    }
  }
})();
