'use strict';
const { runEngine } = require('C:/Users/sleyt/sentinel-cloud/docs/benchmarks/runner/engines.cjs');
(async () => {
  const c = `{
  "name": "legit-util",
  "version": "1.0.0",
  "scripts": {
    "postinstall": "node scripts/postinstall.js",
    "build": "tsc -p ."
  }
}`;
  const r = await runEngine('cli', 'package.json', c);
  console.log(JSON.stringify(r.alerts, null, 1));
})();
