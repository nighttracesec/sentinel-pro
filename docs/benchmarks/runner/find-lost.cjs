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

// Check specific packages that are on the edge
const suspectPkgs = [
  'passports-js@0.7.0', 'rate-map@1.0.3', 'rate-map@1.0.4',
  'web3-provider-patchers@1.0.1', 'epsilonprotect@1.0.0',
  'web3tool-eth-accounts@4.0.5', 'client-req-scopes@3.4.3',
  'javastoreid@1.0.0', 'jquery-lh@0.1.2'
];

(async () => {
  let flagged = 0, missed = 0;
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
      if (suspectPkgs.some(s => key === s)) {
        console.log('MISSED:', key);
      }
    }
  }
  console.log('\nTotal flagged:', flagged, '/ missed:', missed, '/ recall:', (flagged/(flagged+missed)*100).toFixed(1) + '%');
})();
