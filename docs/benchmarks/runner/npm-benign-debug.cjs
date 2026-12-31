'use strict';
const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');

const dir = 'C:/Users/sleyt/benchmark-corpus/npm/work/benign/lodash@4.17.21/package';
const files = [];
const walk = d => {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p);
    else files.push(p);
  }
};
walk(dir);
const byRule = {};
(async () => {
  for (const fp of files.slice(0, 200)) {
    for (const eng of ['cloud', 'cli', 'oracle']) {
      let r;
      try {
        r = await runEngine(eng, path.basename(fp), fs.readFileSync(fp, 'utf8'));
      } catch (e) { r = { alerts: [] }; }
      for (const a of r.alerts || []) {
        const key = `${eng}:${a.type || a.ruleId || a.findingId || '?'}`;
        byRule[key] = (byRule[key] || 0) + 1;
      }
    }
  }
  const sorted = Object.entries(byRule).sort((a, b) => b[1] - a[1]);
  for (const [k, v] of sorted.slice(0, 25)) console.log(`${v}\t${k}`);
})();
