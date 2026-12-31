'use strict';
const fs = require('fs');
const { runEngine } = require('./engines.cjs');

const files = {
  'api_commands.js':
    '/home2/.../device-mqtt/1.0.11/package/build/api_commands.js',
};

const j = JSON.parse(
  fs.readFileSync(
    'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label/device-mqtt/1.0.11/device-mqtt-1.0.11-analysis.json',
    'utf8',
  ),
);
const entries = Object.entries(j.malicious_code);

(async () => {
  for (const [fp, code] of entries) {
    const filename = fp.split('/').pop();
    for (const eng of ['cloud', 'cli', 'oracle']) {
      const r = await runEngine(eng, filename, code);
      const alerts = r.alerts || [];
      console.log(`${filename} [${eng}] alerts=${alerts.length}`);
      if (alerts.length) {
        console.log(
          '   ',
          JSON.stringify(alerts.slice(0, 4).map(a => ({ type: a.type || a.ruleId || a.findingId, sev: a.riskLevel || a.severity, cat: a.category || a.classification }))),
        );
      }
    }
  }
})();
