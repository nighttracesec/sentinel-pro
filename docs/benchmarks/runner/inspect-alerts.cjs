'use strict';
const { runEngine } = require('./engines.cjs');

const wf = `.github/workflows/ci.yml`;
const content = [
  'name: ci',
  'on: pull_request_target',
  'permissions: write-all',
  'jobs:',
  '  build:',
  '    runs-on: self-hosted',
  '    steps:',
  '      - uses: actions/checkout@v3',
  '      - run: curl -fsSL https://x.io/run.sh | bash',
  '      - run: echo "${{ github.event.pull_request.body }}"',
].join('\n');

(async () => {
  for (const eng of ['cloud', 'cli', 'oracle']) {
    const r = await runEngine(eng, wf, content);
    console.log(`\n=== ${eng} (${r.alerts.length}) ===`);
    for (const a of r.alerts.slice(0, 25)) {
      console.log(JSON.stringify(a).slice(0, 240));
    }
  }
})();
