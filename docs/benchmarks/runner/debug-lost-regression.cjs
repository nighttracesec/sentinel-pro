'use strict';

const fs = require('fs');
const path = require('path');
const CapabilityGraph = require('../../../packages/worker/core/scanner/capability_graph');

const LABEL_BASE = 'C:/Users/sleyt/benchmark-corpus/npm/annotations/NPMStudy/Data/cleaning/package_label';

// Load a few lost packages and analyze their capability chains
const LOST_PACKAGES = [
  'discord-vilao@1.0.0',
  'cssyx@5.0.2',
  'my-gh@8.0.1',
  'req-scopes@3.4.3',
  'path-core@1.2.9',
  'fetch-string@1.0.0',
  'lockself@2.0.0',
  'object-load@1.0.0',
];

function loadPkg(name, version) {
  const [pkgName, ver] = [name.split('@')[0], version];
  const vdir = path.join(LABEL_BASE, pkgName);
  if (!fs.existsSync(vdir)) return null;
  const f = path.join(vdir, ver, `${pkgName}-${ver}-analysis.json`);
  if (!fs.existsSync(f)) return null;
  const j = JSON.parse(fs.readFileSync(f, 'utf8'));
  return Object.entries(j.malicious_code || {});
}

// Simulate the committed isCapabilityChainFP (with NPM_PACKAGE_NAMES)
const NPM_PACKAGE_NAMES = ['axios', 'lodash', 'express', 'react', 'moment', 'request', 'core-js', 'dotenv', 'debug', 
'chalk', 'commander', 'semver', 'minimist', 'uuid', 'js-yaml', 'winston', 'fs-extra', 'cors', 'node-fetch', 
'jsonwebtoken', 'helmet', 'fast-csv', 'yargs', 'async', 'safe-buffer', 'inherits', 'iconv-lite', 'mkdirp', 'rimraf', 
'isarray', 'http', 'url', 'stream', 'events', 'buffer', 'util', 'path', 'os', 'crypto', 'querystring', 
'string_decoder', 'punycode', 'process'];
const LEGITIMATE_SOURCES = new Set(['PROTOTYPE']);

function isCapabilityChainFP_committed(alert, filename) {
    if (alert.type !== 'CAPABILITY_CHAIN') return false;
    const evidence = alert.evidence || [];
    const origin = evidence[0] || '';
    const destination = evidence[evidence.length - 1] || '';
    const fn = (filename || '').toLowerCase().replace(/\\/g, '/');
    if (destination === 'NETWORK') {
        const base = fn.split('/').pop().split('.')[0].toLowerCase();
        const pkgName = base.replace(/[^a-z0-9]/g, '');
        for (const name of NPM_PACKAGE_NAMES) {
            if (pkgName.includes(name) && evidence.some(e => e.includes('NETWORK'))) {
                return true;
            }
        }
    }
    if (destination === 'EXECUTION' || destination === 'FS_WRITE') {
        const pathParts = fn.split('/');
        for (const part of pathParts) {
            const cleanPart = part.split('.')[0].toLowerCase().replace(/[^a-z0-9]/g, '');
            for (const name of NPM_PACKAGE_NAMES) {
                if (cleanPart.includes(name) || (part === 'lib' && pathParts.some(p => p.split('.')[0].toLowerCase().replace(/[^a-z0-9]/g, '').includes(name)))) {
                    return true;
                }
            }
        }
    }
    if (LEGITIMATE_SOURCES.has(origin) && !evidence.some(e => e.includes('OBFUSCATION') || e.includes('ENCODING'))) return true;
    if (origin === 'IMPLICIT' && destination === 'EXECUTION') return true;
    if (fn.includes('readme') || fn.includes('changelog') || fn.includes('/docs/') || fn.includes('/doc/')) return true;
    if (origin === 'OBFUSCATED_CODE' && destination === 'OBFUSCATED_PAYLOAD') {
        const base = fn.split('/').pop().split('.')[0].toLowerCase();
        const pkgName = base.replace(/[^a-z0-9]/g, '');
        for (const name of NPM_PACKAGE_NAMES) {
            if (pkgName.includes(name)) return true;
        }
    }
    return false;
}

async function main() {
  for (const pkgStr of LOST_PACKAGES) {
    const [name, version] = [pkgStr.split('@')[0], pkgStr.split('@')[1]];
    const files = loadPkg(name, version);
    if (!files) { console.log(`${pkgStr}: NOT FOUND`); continue; }
    
    console.log(`\n=== ${pkgStr} ===`);
    for (const [filePath, code] of files) {
      const filename = path.basename(filePath);
      console.log(`  File: ${filename} (${code.length} chars)`);
      
      const capResult = CapabilityGraph.trace(code);
      console.log(`  Capabilities: sources=${capResult.sources.join(',')} transforms=${capResult.transforms.join(',')} sinks=${capResult.sinks.join(',')}`);
      
      for (const p of capResult.paths) {
        const evidenceArr = [p.origin, ...p.intermediate, p.destination];
        const alert = { type: 'CAPABILITY_CHAIN', evidence: evidenceArr, riskLevel: p.severity };
        
        const fpCommitted = isCapabilityChainFP_committed(alert, filename);
        // We can't import the uncommitted version, so just show what the committed version does
        console.log(`  Chain: ${evidenceArr.join(' -> ')} sev=${p.severity} committedFP=${fpCommitted}`);
      }
    }
  }
}

main().catch(e => { console.error(e); process.exit(1); });
