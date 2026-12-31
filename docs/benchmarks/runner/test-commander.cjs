'use strict';
const fs = require('fs');
const CapabilityGraph = require('C:/Users/sleyt/sentinel-cloud/packages/worker/core/scanner/capability_graph');

const commanderFile = 'C:/Users/sleyt/benchmark-corpus/npm/work/benign/commander@12.1.0/package/lib/command.js';
const content = fs.readFileSync(commanderFile, 'utf8');

const ARBITRARY_EXEC = [
  { idx: 0, re: /exec\s*\(\s*['"`][^'"]*(?:chmod|nohup|rm\s+-rf|wget|curl|bash|sh\s+-c|python|nc|netcat|\/dev\/tcp)/i },
  { idx: 1, re: /exec\s*\(\s*['"`][^'"]*(?:&&|;|\|)\s*(?:chmod|nohup|rm|wget|curl|bash|sh|python|nc|netcat)/i },
  { idx: 2, re: /spawn\s*\(\s*['"](?:bash|sh|cmd|powershell|pwsh)['"]/i },
  { idx: 3, re: /execSync\s*\(\s*['"`][^'"]*(?:chmod|nohup|rm\s+-rf|wget|curl|bash|sh|python)/i },
  { idx: 4, re: /var\s+\w+\s*=\s*eval\s*;|indirect\s*\(\s*\w+\s*\)/ },
  { idx: 5, re: /exec\s*\(\s*`\s*\$\{[^}]+\}/ },
  { idx: 6, re: /exec\s*\(\s*\w+\s*\+\s*['"]/ },
  { idx: 7, re: /child_process[^;]*exec\s*\(/ },
  { idx: 8, re: /require\s*\(\s*['"]child_process['"]\s*\)\s*[\.\[]/ },
  { idx: 9, re: /require\s*\(\s*['"][^'"]*child[_\-]?process/ },
];

for (const { idx, re } of ARBITRARY_EXEC) {
  const m = content.match(re);
  if (m) {
    console.log('Pattern', idx, 'matches:', m[0].substring(0, 120));
  }
}
