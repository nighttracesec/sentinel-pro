'use strict';

const path = require('path');
const cloud = require(path.resolve(__dirname, '..', '..', '..', 'packages', 'worker', 'core', 'scanner', 'index.js'));

const testFiles = [
    { name: 'test.ps1', content: 'Invoke-Expression test' },
    { name: 'test.js', content: 'document.cookie' },
    { name: 'package.json', content: '{"dependencies":{"lodash":"1.0.0"}}' },
    { name: 'package-lock.json', content: '{"packages":{"node_modules/x":{"version":"1.0.0"}}}' },
    { name: 'test.ts', content: 'console.log(1)' },
    { name: 'test.py', content: 'print(1)' },
    { name: 'test.go', content: 'package main' },
];

(async () => {
    for (const f of testFiles) {
        const scan = await cloud.scanFile(f.name, f.content, null, { mode: 'local' });
        const alerts = scan.rawAlerts || scan.alerts || [];
        console.log(f.name + ': alerts=' + alerts.length);
        alerts.forEach(a => console.log('  type=' + a.type + ' riskLevel=' + a.riskLevel));
    }
})();
