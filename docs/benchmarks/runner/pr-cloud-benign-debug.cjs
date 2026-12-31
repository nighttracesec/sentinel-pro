'use strict';
const fs = require('fs');
const cloud = require('C:/Users/sleyt/sentinel-cloud/packages/worker/core/scanner/index.js');

const cases = {
  'package.json (lodash/axios/react)': `{
  "name": "web-app",
  "version": "2.1.0",
  "dependencies": {
    "lodash": "4.17.21",
    "axios": "1.7.2",
    "react": "18.3.1"
  }
}`,
  'package-lock.json (valid)': `{
  "name": "app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/dep": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/dep/-/dep-1.0.0.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    }
  }
}`,
  'ci.yml (npm ci + test)': `name: CI
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - name: Install
        run: npm ci
      - name: Test
        run: npm test`,
  'install.sh (curl+tar benign)': `#!/usr/bin/env bash
set -euo pipefail
echo "downloading release archive"
curl -fsSL https://github.com/org/tool/releases/download/v1.2.0/tool.tar.gz -o /tmp/tool.tar.gz
tar -xzf /tmp/tool.tar.gz -C /usr/local/bin
echo "installed"`,
};

(async () => {
  for (const [label, content] of Object.entries(cases)) {
    const scan = await cloud.scanFile(label.includes('ci.yml') ? '.github/workflows/ci.yml' : label.includes('install.sh') ? 'install.sh' : label.includes('package-lock') ? 'package-lock.json' : 'package.json', content, null, { mode: 'local' });
    const alerts = scan.rawAlerts || scan.alerts || [];
    const byType = {};
    for (const a of alerts) byType[a.type] = (byType[a.type] || 0) + 1;
    console.log(`\n${label}: verdict=${scan.verdict} impact=${scan.impactScore} alerts=${alerts.length}`);
    console.log(JSON.stringify(byType));
  }
})();
