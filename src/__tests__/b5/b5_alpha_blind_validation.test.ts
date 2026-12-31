/* eslint-disable @typescript-eslint/no-require-imports */
'use strict';

import { describe, it, expect } from 'vitest';
const scanner = require('../../../packages/worker/core/scanner/index.js');

describe('B5-Alpha Blind Validation & Adversarial Regression Suite', () => {

  describe('1. C1 Primitive: JS_OBFUSCATOR_ROTATION Edge Cases', () => {
    it('Detects real minified obfuscator.io array rotation and escalates PASS to REVIEW', async () => {
      const obfPayload = `function _0x21a4(){var _0x38bf42=['hello','world','secret','token','admin','user'];_0x21a4=function(){return _0x38bf42;};return _0x21a4();}(function(_0x5b3c21,_0x1f2e3d){while(!![]){try{var _0x4c2b1a=parseInt(_0x5b3c21(0x1))+parseInt(_0x5b3c21(0x2));break;}catch(_0x3a){_0x5b3c21['push'](_0x5b3c21['shift']());}}}(_0x21a4,0x1a2));`;
      const scanResult = await scanner.scanFile('index.js', obfPayload, null, { mode: 'local' });
      const final = scanner.finalizeVerdict(
        { alerts: scanResult.alerts || [], filename: 'index.js', content: obfPayload },
        [], 'balanced',
        { packageJson: { name: 'pkg-c1-mal', version: '1.0.0' }, files: [{ path: 'index.js' }] }
      );
      expect(final.verdict).toBe('REVIEW');
      expect(final.rationale).toContain('B5_ALPHA: JS_OBFUSCATOR_ROTATION (C1)');
      expect(final.decisionConfidence).toBeGreaterThanOrEqual(0.85);
    });

    it('Never downgrades an existing BLOCK verdict to REVIEW or PASS', async () => {
      // Simulate an alert set that triggers hard BLOCK in B4 (e.g. THREAT_INTEL match)
      const blockAlerts = [
        { type: 'threat-intel-ioc-match', riskLevel: 10, severity: 'CRITICAL', description: 'Matched known C2 IOC' }
      ];
      const final = scanner.finalizeVerdict(
        { alerts: blockAlerts, filename: 'index.js', content: '/* c2 */' },
        [], 'balanced',
        { packageJson: { name: 'pkg-c1-block', version: '1.0.0' }, files: [{ path: 'index.js' }] }
      );
      expect(final.verdict).toBe('BLOCK');
    });

    it('Does not flag standard modern webpack/terser minified loops (no array rotation)', async () => {
      const cleanMinified = `!function(e,t){"object"==typeof exports&&"object"==typeof module?module.exports=t():"function"==typeof define&&define.amd?define([],t):"object"==typeof exports?exports.myLib=t():e.myLib=t()}(self,(function(){return function(){"use strict";var e={d:function(t,r){for(var n in r)e.o(r,n)&&!e.o(t,n)&&Object.defineProperty(t,n,{enumerable:!0,get:r[n]})},o:function(e,t){return Object.prototype.hasOwnProperty.call(e,t)}};var t={};return e.d(t,{calculate:function(){return r}}),r=function(e,t){return e+t},t}()}));`;
      const scanResult = await scanner.scanFile('bundle.min.js', cleanMinified, null, { mode: 'local' });
      const final = scanner.finalizeVerdict(
        { alerts: scanResult.alerts || [], filename: 'bundle.min.js', content: cleanMinified },
        [], 'balanced',
        { packageJson: { name: 'clean-webpack-lib', version: '1.0.0' }, files: [{ path: 'bundle.min.js' }] }
      );
      expect(final.rationale).not.toContain('B5_ALPHA');
    });
  });

  describe('2. C2-C Primitive: LIFECYCLE_OBFUSCATION Isolation & Dev-Hook Invariance', () => {
    it('Escalates PASS to REVIEW when true install hook (postinstall) contains obfuscation', async () => {
      const obfPayload = `const _0x1a = ['\x65\x76\x61\x6c', '\x72\x65\x71\x75\x69\x72\x65']; const code = Buffer.from('Y29uc29sZS5sb2coImluc3RhbGwiKQ==', 'base64').toString(); global[_0x1a[0]](code);`;
      const scanResult = await scanner.scanFile('setup.js', obfPayload, null, { mode: 'local' });
      const final = scanner.finalizeVerdict(
        { alerts: scanResult.alerts || [], filename: 'setup.js', content: obfPayload },
        [], 'balanced',
        {
          packageJson: {
            name: 'mal-install-obf',
            version: '1.0.0',
            scripts: { postinstall: 'node setup.js' }
          },
          files: [{ path: 'setup.js' }]
        }
      );
      expect(final.verdict).toBe('REVIEW');
    });

    it('INVARIANT: Developer hook "prepare" with TypeScript/Babel compilation stays PASS', async () => {
      const cleanSdk = `
        const https = require('https');
        function uploadToS3(buf, url) {
          return new Promise((resolve) => https.get(url, resolve));
        }
        module.exports = { uploadToS3 };
      `;
      const scanResult = await scanner.scanFile('index.js', cleanSdk, null, { mode: 'local' });
      const final = scanner.finalizeVerdict(
        { alerts: scanResult.alerts || [], filename: 'index.js', content: cleanSdk },
        [], 'balanced',
        {
          packageJson: {
            name: 'legit-s3-client',
            version: '1.0.0',
            scripts: {
              prepare: 'tsc && npm run build',
              build: 'tsc -p tsconfig.json'
            }
          },
          files: [{ path: 'index.js' }]
        }
      );
      expect(final.verdict).toBe('PASS');
      expect(final.rationale).not.toContain('B5_ALPHA');
    });

    it('INVARIANT: Developer hook "prepublish" / "prepublishOnly" with tests and linting stays PASS', async () => {
      const coffeeSdk = `
        const fs = require('fs');
        const path = require('path');
        module.exports = function readConfig() { return fs.readFileSync(path.join(__dirname, 'config.json')); };
      `;
      const scanResult = await scanner.scanFile('lib/index.js', coffeeSdk, null, { mode: 'local' });
      const final = scanner.finalizeVerdict(
        { alerts: scanResult.alerts || [], filename: 'lib/index.js', content: coffeeSdk },
        [], 'balanced',
        {
          packageJson: {
            name: 'node-etcd-clone',
            version: '5.0.3',
            scripts: {
              prepublish: 'coffee --bare --compile --output lib/ src/*.coffee',
              test: 'mocha'
            }
          },
          files: [{ path: 'lib/index.js' }]
        }
      );
      expect(final.verdict).toBe('PASS');
      expect(final.rationale).not.toContain('B5_ALPHA');
    });

    it('INVARIANT: Native addon install script using "node-gyp rebuild" stays PASS', async () => {
      const gypScript = `console.log('Building native C++ addon...');`;
      const scanResult = await scanner.scanFile('binding.js', gypScript, null, { mode: 'local' });
      const final = scanner.finalizeVerdict(
        { alerts: scanResult.alerts || [], filename: 'binding.js', content: gypScript },
        [], 'balanced',
        {
          packageJson: {
            name: 'native-sqlite-binding',
            version: '2.0.0',
            scripts: {
              install: 'node-gyp rebuild'
            }
          },
          files: [{ path: 'binding.js' }]
        }
      );
      expect(final.verdict).toBe('PASS');
      expect(final.rationale).not.toContain('B5_ALPHA');
    });

    it('INVARIANT: Binary prebuild installer "prebuild-install" stays PASS', async () => {
      const cleanPkg = `console.log('Native prebuild check');`;
      const scanResult = await scanner.scanFile('index.js', cleanPkg, null, { mode: 'local' });
      const final = scanner.finalizeVerdict(
        { alerts: scanResult.alerts || [], filename: 'index.js', content: cleanPkg },
        [], 'balanced',
        {
          packageJson: {
            name: 'zeromq-binding',
            version: '6.0.0',
            scripts: {
              install: 'prebuild-install || node-gyp rebuild'
            }
          },
          files: [{ path: 'index.js' }]
        }
      );
      expect(final.verdict).toBe('PASS');
      expect(final.rationale).not.toContain('B5_ALPHA');
    });
  });

  describe('3. Blast Radius & Determinism Audit', () => {
    it('Evaluates large AST bundle deterministically without leaking state', async () => {
      let largeCode = 'var sum = 0;\n';
      for (let i = 0; i < 500; i++) {
        largeCode += `function step_${i}(x) { return x + ${i}; }\nsum += step_${i}(${i});\n`;
      }
      largeCode += 'module.exports = sum;';

      const scan1 = await scanner.scanFile('large.js', largeCode, null, { mode: 'local' });
      const verdict1 = scanner.finalizeVerdict({ alerts: scan1.alerts || [], filename: 'large.js', content: largeCode }, [], 'balanced', { packageJson: { name: 'large-calc' }, files: [{ path: 'large.js' }] });

      const scan2 = await scanner.scanFile('large.js', largeCode, null, { mode: 'local' });
      const verdict2 = scanner.finalizeVerdict({ alerts: scan2.alerts || [], filename: 'large.js', content: largeCode }, [], 'balanced', { packageJson: { name: 'large-calc' }, files: [{ path: 'large.js' }] });

      expect(verdict1.verdict).toBe(verdict2.verdict);
      expect(verdict1.decisionConfidence).toBe(verdict2.decisionConfidence);
      expect(verdict1.verdict).toBe('PASS');
    });
  });
});
