'use strict';
const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');
const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

const pkgs = [];
for (const d of fs.readdirSync(LABEL_BASE)) {
  const vdir = path.join(LABEL_BASE, d);
  if (!fs.statSync(vdir).isDirectory()) continue;
  for (const v of fs.readdirSync(vdir)) {
    const f = path.join(vdir, v, `${d}-${v}-analysis.json`);
    if (!fs.existsSync(f)) continue;
    try {
      const j = JSON.parse(fs.readFileSync(f, 'utf8'));
      const mc = j.malicious_code || {};
      const files = Object.entries(mc);
      if (!files.length) continue;
      pkgs.push({ name: d, version: v, files });
    } catch (e) {}
  }
}

(async () => {
  let flagged = 0, missed = 0;
  const missedPkgs = [];
  for (const pkg of pkgs) {
    const key = `${pkg.name}@${pkg.version}`;
    let pkgFlagged = false;
    for (const [fp, code] of pkg.files) {
      const filename = path.basename(fp) || 'file';
      try {
        const r = await runEngine('cloud', filename, code);
        if (r.alerts && r.alerts.length) { pkgFlagged = true; break; }
      } catch (e) {}
    }
    if (pkgFlagged) flagged++;
    else {
      missed++;
      missedPkgs.push({ key, codeLen: pkg.files[0]?.[1]?.length || 0, lines: pkg.files[0]?.[1]?.split('\n').length || 0 });
    }
  }
  console.log('Flagged:', flagged, '/ Missed:', missed, '/ Recall:', (flagged/(flagged+missed)*100).toFixed(1) + '%');
  console.log('\nMissed packages by size:');
  missedPkgs.sort((a, b) => b.codeLen - a.codeLen);
  for (const p of missedPkgs.slice(0, 20)) {
    console.log('  ' + p.key + ': ' + p.codeLen + ' chars, ' + p.lines + ' lines');
  }
})();
