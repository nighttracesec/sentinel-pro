'use strict';
const CapabilityGraph = require('C:/Users/sleyt/sentinel-cloud/packages/worker/core/scanner/capability_graph');
const fs = require('fs');

const axiosFile = 'C:/Users/sleyt/benchmark-corpus/npm/work/benign/axios@1.7.2/package/dist/axios.js';
const axiosContent = fs.readFileSync(axiosFile, 'utf8');
const r1 = CapabilityGraph.trace(axiosContent);
console.log('axios dist/axios.js:');
console.log('  sources:', r1.sources);
console.log('  sinks:', r1.sinks);
console.log('  paths:', r1.paths.length);
for (const p of r1.paths) {
  console.log('    ', p.origin, '->', p.destination, 'severity:', p.severity, 'isHeuristic:', p.isHeuristic);
}

// Check content for filter triggers
const hasObfusc = /_0x[a-f0-9]{4,}|\\x[0-9a-fA-F]{2}|fromCharCode|atob\s*\(/.test(axiosContent);
const hasDangerous = /(?:chmod|nohup|rm\s+-rf|wget|curl|bash|sh\s+-c|python|nc|netcat|\/dev\/tcp|base64|atob|fromCharCode|eval\s*\(|new\s+Function)/.test(axiosContent);
const hasNetwork = /(?:fetch\s*\(|XMLHttpRequest|https?\.(?:get|request)|axios|nodemailer|dns\.resolve)/.test(axiosContent);
console.log('  hasObfuscation:', hasObfusc);
console.log('  hasDangerousPayload:', hasDangerous);
console.log('  hasNetwork:', hasNetwork);
console.log('  lines:', axiosContent.split('\n').length);
