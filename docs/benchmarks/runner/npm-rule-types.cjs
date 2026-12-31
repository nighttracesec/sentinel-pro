'use strict';
const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');

const base = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';
const pkgs = [];
for (const d of fs.readdirSync(base)) {
  const vdir = path.join(base, d);
  if (!fs.statSync(vdir).isDirectory()) continue;
  for (const v of fs.readdirSync(vdir)) {
    const f = path.join(vdir, v, `${d}-${v}-analysis.json`);
    if (!fs.existsSync(f)) continue;
    try {
      const j = JSON.parse(fs.readFileSync(f, 'utf8'));
      const files = Object.entries(j.malicious_code || {});
      if (files.length) pkgs.push(files);
    } catch (e) {}
  }
}
const byRule = { cloud: {}, cli: {}, oracle: {} };
(async () => {
  for (const files of pkgs) {
    for (const [fp, code] of files) {
      const filename = fp.split('/').pop() || 'file';
      for (const eng of ['cloud', 'cli', 'oracle']) {
        let r;
        try { r = await runEngine(eng, filename, code); } catch (e) { r = { alerts: [] }; }
        for (const a of r.alerts || []) {
          const id = a.type || a.ruleId || a.findingId || '?';
          byRule[eng][id] = (byRule[eng][id] || 0) + 1;
        }
      }
    }
  }
  for (const eng of ['cloud', 'cli', 'oracle']) {
    console.log('=== ' + eng + ' ===');
    Object.entries(byRule[eng]).sort((a, b) => b[1] - a[1]).slice(0, 12).forEach(([k, v]) => console.log(`${v}\t${k}`));
  }
})();
