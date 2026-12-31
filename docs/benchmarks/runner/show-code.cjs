'use strict';
const fs = require('fs');
const path = require('path');
const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

const tests = [
  ['lockself', '2.0.0'],
  ['logoiconic', '1.0.0'],
  ['my-little-snippet', '1.0.5'],
  ['myplaintext', '1.0.2'],
  ['ladder-text-js', '1.0.0'],
  ['seller-journey', '1.0.0'],
];

for (const [name, version] of tests) {
  const f = path.join(LABEL_BASE, name, version, name + '-' + version + '-analysis.json');
  if (!fs.existsSync(f)) continue;
  const j = JSON.parse(fs.readFileSync(f, 'utf8'));
  const mc = j.malicious_code || {};
  for (const [fp, code] of Object.entries(mc)) {
    console.log('\n=== ' + name + '@' + version + ' (' + path.basename(fp) + ') ===');
    console.log(code.substring(0, 400));
  }
}
