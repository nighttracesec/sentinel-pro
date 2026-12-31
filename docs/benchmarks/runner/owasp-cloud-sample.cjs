'use strict';
const fs = require('fs');
const path = require('path');
const { runEngine } = require('./engines.cjs');

const TESTCODE = 'C:/Users/sleyt/benchmark-corpus/owasp/src/main/java/org/owasp/benchmark/testcode';
const names = ['BenchmarkTest00001.java', 'BenchmarkTest00251.java', 'BenchmarkTest02740.java'];
(async () => {
  for (const n of names) {
    const content = fs.readFileSync(path.join(TESTCODE, n), 'utf8');
    const r = await runEngine('cloud', n, content);
    const byId = {};
    for (const a of r.alerts) byId[a.type || a.id] = (byId[a.type || a.id] || 0) + 1;
    console.log(n, 'alerts=' + r.alerts.length);
    console.log(JSON.stringify(byId, null, 0));
  }
})();
