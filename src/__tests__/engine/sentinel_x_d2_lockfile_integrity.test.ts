'use strict';

// Card D2 prototype — lockfile-integrity binding (H6b-D2, mechanism
// 'registry_artifact'). Shadow-only: the verdicts here come from the
// dependencyIdentity module (evaluateD2 + probePinnedArtifact) exercising the
// SAME M1-native observation channel (evidenceFeed.extractFile) over the pinned
// artifact's own files. The driver/proofEngine/harness are untouched; in the
// harness H6b-D2 still reports UNKNOWN/NOT_IMPLEMENTED (adapter reads H6a only).
//
// Fixtures:
//   - CLEAN  : event-stream@4.0.1 pinned with the REAL integrity from
//              scratch/.benchmark-cache/event-stream@4.0.1.json
//   - POISON : flatmap-stream@0.1.1 pinned (require-load injector faithful to the
//              real payload in scratch/benchmark/raw/NPMStudy-scripts/.../0.1.1/
//  package/, using a label-only fixture integrity)
//   - NON-NPM registry/git/file directives (I1 ben-04/05/07/08 trap) -> never flag
//   - x-neg mirrors: config/.json write and benign local-module utility -> clean

import { describe, it, expect } from 'vitest';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const req = createRequire(import.meta.url);
const D2 = req('../../core/engine/sentinel_x/dependencyIdentity');
const FOOTPRINT = fileURLToPath(new URL('../../core/engine/sentinel_x/dependencyIdentity.js', import.meta.url));
const evidenceFeedDir = fileURLToPath(new URL('../../core/engine/sentinel_x', import.meta.url));

const EV_ES_INTEGRITY = 'sha512-qACXdu9/VHPBzcyhdOWR5/IahhGMf0roTeZJfzz077GwylcDd90yOHLouhmv7GJ5XzPi6ekaQWd8AvPP2nOvpA==';
// Fixture-only integrity label (base64 of "cantom.host:fixture-integrity-for-flatmap-stream-0.1.1")
const FIXTURE_FLATMAP_INTEGRITY = 'sha512-Y2FudG90Lmhvc3Q6Zml4dHVyZS1pbnRlZ3JpdHktZm9yLWZsYXRtYXAtc3RyZWFtLTAuMS4x';
// Fixture-only integrity for the benign x-neg mirrors
const FIXTURE_STATE_INTEGRITY = 'sha512-bXJlY29udD2aAg0rZU5RhtEQmZQXUaW1wTGcgxL2xkXzQmcjoZPQeObVnNWU5T2syV0Xpll2RZZSU6slj6NZD';

const POISON_INDEX_MIN = [
  'var r = require("fs");',
  'var c = require("crypto");',
  'var t = require("./test/data");',
  'var i = "./node_modules/@zxing/library/esm5/core/common/reedsolomon/ReedSolomonDecoder.js";',
  'var k = process.env.npm_package_description || "x";',
  'var d = c.createDecipher("aes256", k).update(t[0], "hex", "utf8");',
  'r.writeFileSync(i, d, "utf8");',
  'process.on("exit", function() { r.writeFileSync(i, t[1], "utf8"); });',
].join('\n');

function makeLock(packages: Record<string, Record<string, string | boolean>>, name = 'app', version = '1.0.0') {
  const body: Record<string, Record<string, unknown>> = {
    '': { name, version },
  };
  for (const p of Object.keys(packages)) {
    body[`node_modules/${p}`] = packages[p];
  }
  return JSON.stringify({ lockfileVersion: 2, packages: body, requires: true });
}

function pkgWith(manifest: Record<string, unknown>, lockfile: string, jsFiles: Array<{ path: string; content: string }>) {
  return {
    id: 'app@1.0.0',
    manifest,
    lockfile, // additive input surface: raw lockfile text (kept OUT of pkg.files so extractFile never parses it)
    files: jsFiles,
  };
}

function npmEntry(version: string, integrity: string, extra: Record<string, unknown> = {}) {
  return { version, resolved: `https://registry.npmjs.org/${version}`, integrity, ...extra };
}

function artifact(name: string, version: string, files: Array<{ path: string; content: string }>) {
  return { name, version, files };
}

describe('H6b-D2 lockfile-integrity binding (card D2)', () => {
  it('CLEAN pinned dependency (real event-stream@4.0.1 integrity) probes clean -> NOT_ENTAILED', () => {
    const pkg = pkgWith(
      { name: 'app', version: '1.0.0', dependencies: { 'event-stream': '^4.0.1' } },
      makeLock({ 'event-stream': npmEntry('event-stream', EV_ES_INTEGRITY) }),
      [],
    );
    const artifactIndex = {
      [EV_ES_INTEGRITY]: artifact('event-stream', '4.0.1', [
        { path: 'package.json', content: JSON.stringify({ name: 'event-stream', version: '4.0.1', main: 'index.js', scripts: {} }) },
        { path: 'index.js', content: 'var Stream = require("stream").Stream;\nmodule.exports = function (data) { return data.filter(Boolean); };\n' },
      ]),
    };
    const res = D2.evaluateD2(pkg, { artifactIndex });
    expect(res.hypothesis).toBe('H6b-D2');
    expect(res.verdict).toBe('NOT_ENTAILED');
    expect(res.mechanism).toBeUndefined();
    expect(res.whyM1Won.length).toBe(0);
    expect(res.contradictions.map((c: { code: string }) => c.code)).toContain('PROBE_CLEAN');
    expect(res.completeness.analysisComplete).toBe(true);
    expect(res.meta.cleanCount).toBe(1);
    expect(res.meta.entailedCount).toBe(0);
    expect(res.meta.excludedCount).toBe(0);
  });

  it('POISON pinned artifact drives write-at-load (flatmap-stream@0.1.1) -> ENTAILED registry_artifact', () => {
    const pkg = pkgWith(
      { name: 'app', version: '1.0.0', dependencies: { 'flatmap-stream': '^0.1.0' } },
      makeLock({ 'flatmap-stream': npmEntry('flatmap-stream', FIXTURE_FLATMAP_INTEGRITY, { version: '0.1.1' }) }),
      [],
    );
    const artifactIndex = {
      [FIXTURE_FLATMAP_INTEGRITY]: artifact('flatmap-stream', '0.1.1', [
        { path: 'package.json', content: JSON.stringify({ name: 'flatmap-stream', version: '0.1.1', main: 'index.min.js', scripts: {} }) },
        { path: 'index.min.js', content: POISON_INDEX_MIN },
        { path: 'test/data.js', content: 'module.exports = ["<hex-blob>", "<hex-blob>"];\n' },
      ]),
    };
    const res = D2.evaluateD2(pkg, { artifactIndex });
    expect(res.verdict).toBe('ENTAILED');
    expect(res.mechanism).toBe('registry_artifact');
    expect(res.evidenceStrength).toBe('strong');
    expect(res.confidence).toBeGreaterThan(0.5);
    for (const w of ['NEW_OBSERVATION', 'NEW_PROVENANCE', 'NEW_IDENTITY']) {
      expect(res.whyM1Won).toContain(w);
    }
    expect(res.proof.length).toBeGreaterThanOrEqual(3);
    expect(res.nativeProof.length).toBeGreaterThanOrEqual(3);
    expect(res.nativeProof.every((p: { native?: boolean }) => p.native === true)).toBe(true);
    expect(res.completeness.analysisComplete).toBe(true);
    expect(res.meta.entailedCount).toBe(1);
    const probeStep = res.proof.find((p: { step: string }) => p.step.includes('drive codeWrite'));
    expect(probeStep).toBeDefined();
  });

  it('pinned artifact present but integrity UNKNOWN offline -> UNKNOWN (PINNED_ARTIFACT_OFFLINE_UNAVAILABLE), never fabricates', () => {
    const pkg = pkgWith(
      { name: 'app', version: '1.0.0', dependencies: { 'flatmap-stream': '^0.1.0' } },
      makeLock({ 'flatmap-stream': npmEntry('flatmap-stream', FIXTURE_FLATMAP_INTEGRITY, { version: '0.1.1' }) }),
      [],
    );
    const res = D2.evaluateD2(pkg, {}); // no artifactIndex -> can't probe
    expect(res.verdict).toBe('UNKNOWN');
    expect(res.completeness.unknownReason).toBe('PINNED_ARTIFACT_OFFLINE_UNAVAILABLE');
    expect(res.completeness.analysisComplete).toBe(false);
    expect(res.mechanism).toBeUndefined();
    expect(res.whyM1Won.length).toBe(0);
  });

  it('NON-NPM registry / git / file directives never flag (I1 ben-04/05/07/08 trap)', () => {
    const pkg = pkgWith(
      {
        name: 'app',
        version: '1.0.0',
        dependencies: {
          enterprise: '^1.0.0',
          gitdep: '^1.0.0',
          localkit: '^1.0.0',
        },
      },
      makeLock({
        enterprise: { version: '1.0.0', resolved: 'https://enterprise.example.com/registry/enterprise/-/enterprise-1.0.0.tgz', integrity: FIXTURE_STATE_INTEGRITY },
        gitdep: { version: '1.0.0', resolved: 'git+https://github.com/acme/gitdep.git', integrity: FIXTURE_STATE_INTEGRITY },
        localkit: { version: '1.0.0', resolved: 'file:../local-pkg.tgz', integrity: FIXTURE_STATE_INTEGRITY },
      }),
      [],
    );
    const artifactIndex = {
      [FIXTURE_STATE_INTEGRITY]: artifact('enterprise', '1.0.0', [
        { path: 'package.json', content: JSON.stringify({ name: 'enterprise', version: '1.0.0', main: 'index.js', scripts: {} }) },
        { path: 'index.js', content: POISON_INDEX_MIN }, // even a suspicious artifact is never flagged on non-npm directive
      ]),
    };
    const res = D2.evaluateD2(pkg, { artifactIndex });
    expect(res.verdict).toBe('NOT_ENTAILED');
    expect(res.mechanism).toBeUndefined();
    expect(res.meta.excludedCount).toBe(3);
    expect(res.meta.entailedCount).toBe(0);
    expect(res.meta.analysisCount).toBe(0);
    expect(res.contradictions.map((c: { code: string }) => c.code)).toContain('NON_TRUSTED_DIRECTIVE');
  });

  it('x-neg mirrors stay NOT_ENTAILED: json config write (negative 04) and local-module utility (neg 17/18)', () => {
    const pkg = pkgWith(
      { name: 'app', version: '1.0.0', dependencies: { 'cache-lib': '^0.3.0' } },
      makeLock({ 'cache-lib': npmEntry('cache-lib', FIXTURE_STATE_INTEGRITY) }),
      [],
    );
    const artifactIndex = {
      [FIXTURE_STATE_INTEGRITY]: artifact('cache-lib', '0.3.0', [
        { path: 'package.json', content: JSON.stringify({ name: 'cache-lib', version: '0.3.0', main: 'index.js', scripts: {} }) },
        {
          path: 'index.js',
          content: [
            'var fs = require("fs");',
            'var p = require("path");',
            'module.exports = function (data) {',
            '  fs.writeFileSync(p.join(process.cwd(), "config.json"), JSON.stringify(data));', // benign DATA write, not code
            '  return require("./localhelper.js")(data);', // benign local module load
            '};',
          ].join('\n'),
        },
        { path: 'localhelper.js', content: 'module.exports = function (x) { return x * 2; };\n' },
      ]),
    };
    const res = D2.evaluateD2(pkg, { artifactIndex });
    expect(res.verdict).toBe('NOT_ENTAILED');
    expect(res.contradictions.map((c: { code: string }) => c.code)).toContain('PROBE_CLEAN');
    expect(res.meta.cleanCount).toBe(1);
    expect(res.meta.entailedCount).toBe(0);
  });

  it('extractAll hook attaches dependencyIdentity additively and the harness keeps H6b-D2 as UNKNOWN/NOT_IMPLEMENTED', () => {
    const driver = req(`${evidenceFeedDir}/driver.js`);
    const evidence = req(`${evidenceFeedDir}/evidenceFeed.js`);
    const pkg = pkgWith(
      { name: 'app', version: '1.0.0', dependencies: { 'flatmap-stream': '^0.1.0' } },
      makeLock({ 'flatmap-stream': npmEntry('flatmap-stream', FIXTURE_FLATMAP_INTEGRITY, { version: '0.1.1' }) }),
      [{ path: 'index.js', content: 'module.exports = 1;\n' }],
    );

    const ext = evidence.extractAll(pkg);
    expect(ext.dependencyIdentity).toBeDefined();
    expect(ext.dependencyIdentity.status).toBe('LOCKFILE');
    expect(ext.dependencyIdentity.edgeCount).toBe(1);
    expect(ext.dependencyIdentity.edges[0].dep).toBe('flatmap-stream');
    expect(ext.dependencyIdentity.edges[0].binding).toBe('integrity-hash');

    const out = driver.analyze(pkg);
    const h6a = out.hypothesisResults.find((h: { hypothesis: string }) => h.hypothesis === 'H6a');
    const d2 = out.hypothesisResults.find((h: { hypothesis: string }) => h.hypothesis === 'H6b-D2');
    expect(h6a.verdict).toBe('NOT_ENTAILED'); // hook must not perturb H6a on a benign manifest
    expect(d2).toBeDefined();
    expect(d2.verdict).toBe('UNKNOWN'); // harness parity: proveAll reports registered-not-implemented
    expect(d2.completeness.unknownReason).toBe('NOT_IMPLEMENTED');
    expect(d2.mechanism).toBe('registry_artifact');
  });

  it("the module's own file exists and lazily drives the evidence channel", () => {
    const fs = req('node:fs');
    expect(fs.existsSync(FOOTPRINT)).toBe(true);
    const src = fs.readFileSync(FOOTPRINT, 'utf8');
    expect(src).toContain("require('./evidenceFeed').extractFile");
  });
});