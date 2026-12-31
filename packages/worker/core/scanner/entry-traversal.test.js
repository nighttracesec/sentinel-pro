'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { scanDirectory } = require('./index.js');

// An uploaded package.json is attacker-controlled. Before the containment fix,
// "main": "../outside.js" escaped the extraction root via path.join(root, ref),
// so the scanner analysed arbitrary .js files that happened to exist on the
// worker host and reported their contents as findings.
//
// The payload below is a detectable AWS key so that the difference between
// "entry resolved" and "entry rejected" is observable in rawAlerts rather than
// inferred from a file count.
const PAYLOAD = 'const key = "AKIAIOSFODNN7EXAMPLE";\nmodule.exports = key;\n';

function withRepo(fn) {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'entry-escape-'));
  const repo = path.join(parent, 'repo');
  fs.mkdirSync(repo, { recursive: true });
  let out;
  try {
    out = fn({ parent, repo });
  } catch (e) {
    fs.rmSync(parent, { recursive: true, force: true });
    throw e;
  }
  if (out && typeof out.then === 'function') {
    return out.finally(() => fs.rmSync(parent, { recursive: true, force: true }));
  }
  fs.rmSync(parent, { recursive: true, force: true });
  return out;
}

function scan(repo) {
  return scanDirectory(repo, 'test-repo', 5, {
    mode: 'cloud',
    profile: 'DEFAULT',
    scanType: 'BASELINE',
  });
}

function writeRepo(repo, pkg) {
  fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify(pkg, null, 2), 'utf8');
  fs.writeFileSync(path.join(repo, 'index.js'), 'module.exports = 1;\n', 'utf8');
}

function filesTouched(results) {
  return (results.rawAlerts || [])
    .map((a) => a._fullPath || a._file || '')
    .filter(Boolean);
}

// The invariant under test: whatever package.json declares, the scanner never
// analyses a file outside the extraction root.
function assertContained(results, repo) {
  const rootAbs = path.resolve(repo) + path.sep;
  for (const f of filesTouched(results)) {
    const abs = path.resolve(f);
    assert.ok(
      abs === path.resolve(repo) || abs.startsWith(rootAbs),
      `scanner analysed a file outside the extraction root: ${abs}`,
    );
  }
}

function assertNoFindingFor(results, needle) {
  const hits = (results.rawAlerts || []).filter(
    (a) => String(a._file || '').includes(needle) || String(a._fullPath || '').includes(needle),
  );
  assert.equal(
    hits.length,
    0,
    `expected no finding for ${needle}, got ${hits.length}: ${JSON.stringify(hits.map((h) => h._file))}`,
  );
}

test('legitimate in-root package.json main is still resolved and analysed', async () => {
  await withRepo(async ({ repo }) => {
    writeRepo(repo, { name: 'legit-app', version: '1.0.0', main: './lib/entry.js' });
    fs.mkdirSync(path.join(repo, 'lib'), { recursive: true });
    fs.writeFileSync(path.join(repo, 'lib', 'entry.js'), PAYLOAD, 'utf8');

    const results = await scan(repo);

    // The walker reports nested files by basename, so match on that rather than
    // on the package.json-relative path.
    const hit = (results.rawAlerts || []).find(
      (a) => path.basename(String(a._file || '')) === 'entry.js',
    );
    assert.ok(
      hit,
      `declared in-root main must still be resolved. files=${results.filesScanned} alerts=${JSON.stringify(
        (results.rawAlerts || []).map((a) => a._file),
      )}`,
    );
    assertContained(results, repo);
  });
});

test('package.json main with .. does not escape the extraction root', async () => {
  await withRepo(async ({ parent, repo }) => {
    fs.writeFileSync(path.join(parent, 'outside.js'), PAYLOAD, 'utf8');
    writeRepo(repo, { name: 'evil-app', version: '1.0.0', main: '../outside.js' });

    const results = await scan(repo);

    assertNoFindingFor(results, 'outside.js');
    assertContained(results, repo);
  });
});

test('package.json main with deep .. does not escape the extraction root', async () => {
  await withRepo(async ({ parent, repo }) => {
    fs.writeFileSync(path.join(parent, 'outside.js'), PAYLOAD, 'utf8');
    writeRepo(repo, { name: 'evil-app', version: '1.0.0', main: '../../outside.js' });

    const results = await scan(repo);

    assertNoFindingFor(results, 'outside.js');
    assertContained(results, repo);
  });
});

test('package.json bin with .. does not escape the extraction root', async () => {
  await withRepo(async ({ parent, repo }) => {
    fs.mkdirSync(path.join(parent, 'nested'), { recursive: true });
    fs.writeFileSync(path.join(parent, 'nested', 'secret.js'), PAYLOAD, 'utf8');
    writeRepo(repo, {
      name: 'evil-app',
      version: '1.0.0',
      bin: { cli: '../nested/secret.js' },
    });

    const results = await scan(repo);

    assertNoFindingFor(results, 'secret.js');
    assertContained(results, repo);
  });
});

test('package.json main pointing at an absolute path is rejected', async () => {
  await withRepo(async ({ parent, repo }) => {
    const abs = path.join(parent, 'outside.js');
    fs.writeFileSync(abs, PAYLOAD, 'utf8');
    writeRepo(repo, {
      name: 'evil-app',
      version: '1.0.0',
      main: abs.split(path.sep).join('/'),
    });

    const results = await scan(repo);

    assertNoFindingFor(results, 'outside.js');
    assertContained(results, repo);
  });
});