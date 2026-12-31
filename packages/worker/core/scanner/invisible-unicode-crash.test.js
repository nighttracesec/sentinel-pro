'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { scanDirectory } = require('./index.js');

// The invisible-unicode detector emits `line: index + 1` (a NUMBER), unlike the
// entropy path which maps it to `line_number`. Those alerts reach enrichAlert ->
// deriveSignals, which used to call alert.line.substring() unconditionally. A
// numeric `line` therefore threw "alert.line.substring is not a function" and
// the whole hosted scan was recorded FAILED with no result.
//
// A UTF-8 BOM (\uFEFF) is the cheapest trigger and is extremely common in files
// authored on Windows, so this regression is not exotic.
function withRepo(fn) {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'unicode-crash-'));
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

test('a file containing a UTF-8 BOM does not crash the scan', async () => {
  await withRepo(async ({ repo }) => {
    fs.writeFileSync(path.join(repo, 'index.js'), '\uFEFFconst x = 1;\n', 'utf8');

    let results;
    await assert.doesNotReject(async () => {
      results = await scan(repo);
    }, 'scanDirectory must not throw when an alert carries a numeric line');

    const finding = (results.rawAlerts || []).find(
      (a) => String(a.type || '').startsWith('INVISIBLE_UNICODE'),
    );
    assert.ok(finding, 'the invisible-unicode finding must be preserved');
    assert.equal(typeof finding.line, 'number', 'line stays the numeric line number');
    assert.ok(Array.isArray(finding.signals), 'deriveSignals must still return an array');
  });
});

test('a file with zero-width characters does not crash the scan', async () => {
  await withRepo(async ({ repo }) => {
    fs.writeFileSync(path.join(repo, 'index.js'), '\u200B\u200B\u200B\u200B\u200Bconst y = 2;\n', 'utf8');

    let results;
    await assert.doesNotReject(async () => {
      results = await scan(repo);
    });

    const finding = (results.rawAlerts || []).find(
      (a) => String(a.type || '').startsWith('INVISIBLE_UNICODE'),
    );
    assert.ok(finding, 'the zero-width finding must be preserved');
    assert.ok(Array.isArray(finding.signals));
  });
});
