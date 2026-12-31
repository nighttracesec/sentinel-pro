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

(async () => {
  const missed = [];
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
    if (!pkgFlagged) {
      // Analyze the code for patterns
      const codes = pkg.files.map(f => ({ file: path.basename(f[0]), code: f[1] }));
      const allCode = codes.map(c => c.code).join('\n');
      
      const patterns = {
        hasExec: /exec\s*\(|execSync|spawn\(|child_process/.test(allCode),
        hasRequire: /require\s*\(/.test(allCode),
        hasHttp: /http\.|https\.|fetch\(|XMLHttpRequest|axios/.test(allCode),
        hasEval: /eval\s*\(/.test(allCode),
        hasObfusc: /_0x|atob|fromCharCode|charCodeAt|String\.fromCharCode/.test(allCode),
        hasFs: /require\s*\(\s*['"]fs['"]/.test(allCode),
        hasOs: /require\s*\(\s*['"]os['"]/.test(allCode),
        hasChildProc: /child_process/.test(allCode),
        hasNetwork: /request\(|\.connect|\.listen|net\.|dgram/.test(allCode),
        lines: allCode.split('\n').length,
        hasCurlWget: /curl\s|wget\s|DownloadFile|Invoke-WebRequest/.test(allCode),
        hasShell: /\/bin\/|\/bin\/sh|\/bin\/bash|powershell|cmd\.exe/.test(allCode),
        hasBase64: /base64|Buffer\.from\s*\(\s*['"][A-Za-z0-9+/=]{20,}/.test(allCode),
        hasFetch: /fetch\s*\(\s*['"]https?:/.test(allCode),
      };
      
      missed.push({ key, codeSnippet: allCode.substring(0, 150), files: codes.length, ...patterns });
    }
  }
  
  missed.sort((a, b) => {
    const aScore = (a.hasExec ? 3 : 0) + (a.hasHttp ? 2 : 0) + (a.hasEval ? 2 : 0) + (a.hasChildProc ? 2 : 0) + (a.hasFetch ? 2 : 0);
    const bScore = (b.hasExec ? 3 : 0) + (b.hasHttp ? 2 : 0) + (b.hasEval ? 2 : 0) + (b.hasChildProc ? 2 : 0) + (b.hasFetch ? 2 : 0);
    return bScore - aScore;
  });
  
  console.log('Total missed:', missed.length);
  console.log('\nTop candidates (by detectable patterns):');
  for (const m of missed.slice(0, 20)) {
    const flags = [];
    if (m.hasExec) flags.push('exec');
    if (m.hasHttp) flags.push('http');
    if (m.hasEval) flags.push('eval');
    if (m.hasChildProc) flags.push('child_proc');
    if (m.hasFetch) flags.push('fetch');
    if (m.hasObfusc) flags.push('obfusc');
    if (m.hasFs) flags.push('fs');
    if (m.hasBase64) flags.push('base64');
    console.log(`  ${m.key} [${flags.join(',')}] ${m.lines} lines`);
    console.log(`    ${m.codeSnippet.substring(0, 120)}`);
  }
})();
