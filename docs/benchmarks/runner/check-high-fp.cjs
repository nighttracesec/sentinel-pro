'use strict';
const fs = require('fs');
const path = require('path');
const CapabilityGraph = require('../../../packages/worker/core/scanner/capability_graph');

// Check axios README
const axiosReadme = 'C:/Users/sleyt/benchmark-corpus/npm/work/benign/axios@1.7.2/package/README.md';
if (fs.existsSync(axiosReadme)) {
  const content = fs.readFileSync(axiosReadme, 'utf8');
  const result = CapabilityGraph.trace(content);
  console.log('axios README.md:');
  for (const p of result.paths) {
    console.log('  ', p.origin, '->', p.destination, 'severity:', p.severity, 'transforms:', p.intermediate);
  }
}

// Check core-js internals
const corejsDir = 'C:/Users/sleyt/benchmark-corpus/npm/work/benign/core-js@3.37.1/package';
const corejsFiles = ['internals/parse-json-string.js', 'internals/string-punycode-to-ascii.js', 'modules/es.json.stringify.js', 'modules/es.unescape.js', 'modules/esnext.json.raw-json.js', 'modules/web.atob.js'];
for (const f of corejsFiles) {
  const fp = path.join(corejsDir, f);
  if (fs.existsSync(fp)) {
    const content = fs.readFileSync(fp, 'utf8');
    const result = CapabilityGraph.trace(content);
    if (result.paths.length > 0) {
      console.log(f + ':');
      for (const p of result.paths) {
        console.log('  ', p.origin, '->', p.destination, 'severity:', p.severity, 'transforms:', p.intermediate);
      }
    }
  }
}

// Check moment package.json
const momentPkg = 'C:/Users/sleyt/benchmark-corpus/npm/work/benign/moment@2.30.1/package/package.json';
if (fs.existsSync(momentPkg)) {
  const content = JSON.parse(fs.readFileSync(momentPkg, 'utf8'));
  console.log('\nmoment devDependencies:', JSON.stringify(content.devDependencies, null, 2));
}
