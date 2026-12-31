'use strict';

const fs = require('fs');
const path = require('path');
const CapabilityGraph = require('../../../packages/worker/core/scanner/capability_graph');

const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

function loadMalicious() {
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
  return pkgs.sort((a, b) => `${a.name}/${a.version}`.localeCompare(`${b.name}/${b.version}`));
}

async function main() {
  const malicious = loadMalicious();
  console.log(`Scanning ${malicious.length} packages for chain analysis...`);
  
  const lost = [];
  for (let i = 0; i < malicious.length; i++) {
    const p = malicious[i];
    for (const [filePath, code] of p.files) {
      const filename = path.basename(filePath);
      const result = CapabilityGraph.trace(code);
      
      if (result.paths.length > 0) {
        // This package HAS chains — check if isCapabilityChainFP would filter
        for (const chain of result.paths) {
          const origin = chain.origin;
          const destination = chain.destination;
          const hasDangerousSource = ['SECRET', 'SYSTEM', 'BROWSER_DATA', 'ARBITRARY_EXEC'].includes(origin);
          const hasExecSource = ['ARBITRARY_EXEC', 'REMOTE_SOURCE'].includes(origin);
          
          let filtered = false;
          let filterReason = '';
          
          // Filter 1: No dangerous source → NETWORK
          if (destination === 'NETWORK' && !hasDangerousSource) {
            filtered = true;
            filterReason = `Filter1: ${origin}→NETWORK (no dangerous source)`;
          }
          // Filter 1b: Large file → NETWORK without exec source
          else if (destination === 'NETWORK' && code.length > 10000 && !hasExecSource) {
            filtered = true;
            filterReason = `Filter1b: large file ${origin}→NETWORK (no exec source)`;
          }
          // Filter 2: EXECUTION in long file without obfuscation/payload
          else if (destination === 'EXECUTION') {
            const lineCount = code.split('\n').length;
            if (lineCount > 500) {
              const hasObf = /_0x[a-f0-9]{4,}|\\x[0-9a-fA-F]{2}|fromCharCode|atob\s*\(/.test(code);
              const hasDanger = /(?:wget|curl|base64|\/dev\/tcp|nc\s+|netcat)/.test(code);
              const hasNet = /(?:fetch\s*\(|XMLHttpRequest|https?\.(?:get|request)|axios|nodemailer|dns\.resolve)/.test(code);
              if (!hasObf && !hasDanger && !hasNet) {
                filtered = true;
                filterReason = `Filter2: ${origin}→EXECUTION in ${lineCount}-line file`;
              }
            }
          }
          // Filter 3: FS_WRITE without net/obfuscation
          else if (destination === 'FS_WRITE') {
            const hasNet = /(?:fetch\s*\(|XMLHttpRequest|https?\.(?:get|request)|axios|nodemailer|dns\.resolve)/.test(code);
            const hasObf = /_0x[a-f0-9]{4,}|\\x[0-9a-fA-F]{2}|fromCharCode/.test(code);
            if (!hasNet && !hasObf) {
              filtered = true;
              filterReason = `Filter3: ${origin}→FS_WRITE (no net/obf)`;
            }
          }
          // Filter 5: IMPLICIT→EXECUTION
          else if (origin === 'IMPLICIT' && destination === 'EXECUTION') {
            filtered = true;
            filterReason = `Filter5: IMPLICIT→EXECUTION`;
          }
          
          if (filtered) {
            lost.push({
              pkg: `${p.name}@${p.version}`,
              file: filename,
              chain: `${origin} → ${destination}`,
              sev: chain.severity,
              filterReason,
              codeLen: code.length,
              sources: result.sources,
              sinks: result.sinks,
            });
          }
        }
      }
    }
    if ((i + 1) % 100 === 0) console.log(`  ${i + 1}/${malicious.length}`);
  }
  
  console.log(`\nFiltered chains: ${lost.length}`);
  
  // Group by filter reason
  const byReason = {};
  for (const l of lost) {
    const reason = l.filterReason.split(':')[0];
    if (!byReason[reason]) byReason[reason] = [];
    byReason[reason].push(l);
  }
  
  for (const [reason, items] of Object.entries(byReason)) {
    console.log(`\n--- ${reason} (${items.length} packages) ---`);
    for (const item of items.slice(0, 5)) {
      console.log(`  ${item.pkg} / ${item.file}: ${item.chain} sev=${item.sev} codeLen=${item.codeLen}`);
      console.log(`    sources=${item.sources.join(',')} sinks=${item.sinks.join(',')}`);
    }
    if (items.length > 5) console.log(`  ... and ${items.length - 5} more`);
  }
}

main().catch(e => { console.error(e); process.exit(1); });
