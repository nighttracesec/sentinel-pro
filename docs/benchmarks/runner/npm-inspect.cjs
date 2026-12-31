'use strict';
const fs = require('fs');
const base = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';
const dirs = fs.readdirSync(base);
let withCode = 0, total = 0, bad = 0;
const malformed = [];
for (const d of dirs) {
  const vdir = base + '/' + d;
  if (!fs.statSync(vdir).isDirectory()) continue;
  for (const v of fs.readdirSync(vdir)) {
    const f = vdir + '/' + v + '/' + d + '-' + v + '-analysis.json';
    if (!fs.existsSync(f)) continue;
    total++;
    try {
      const j = JSON.parse(fs.readFileSync(f, 'utf8'));
      const mc = Object.keys(j.malicious_code || {});
      if (mc.length) withCode++;
    } catch (e) {
      bad++;
      if (malformed.length < 5) malformed.push(d + '@' + v);
    }
  }
}
console.log('analysis jsons:', total, '| with malicious_code:', withCode, '| malformed:', bad);
console.log('malformed samples:', JSON.stringify(malformed));
