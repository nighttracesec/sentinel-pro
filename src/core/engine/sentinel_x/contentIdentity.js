'use strict';
/**
 * M1 CONTENT IDENTITY (H6a binding, C1).
 * Content-hash artifact identity: the bytes computed by a WRITE observation
 * (literal payload) vs. the bytes of the subsequently loaded module file
 * (package snapshot content hash). When both sides are observable, byte
 * equality binds the artifact class; byte inequality refutes it. When either
 * side is unobservable the identity channel stays silent (path identity still
 * governs) — never fabricate byte equality.
 *
 * Hash domain: sha256 hex truncated to 24 chars, identical to inputAdapter.shaStr,
 * so loadHash equals the per-file `sha256` field already present on pkg.files[].
 */
// eslint-disable-next-line @typescript-eslint/no-require-imports
const crypto = require('crypto');

function shaStr(s) {
  return crypto.createHash('sha256').update(String(s)).digest('hex').slice(0, 24);
}

function normPath(p) {
  if (p === undefined || p === null) return '';
  return String(p)
    .replace(/^["']|["']$/g, '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/^\.\.\//, '')
    .replace(/\/{2,}/g, '/')
    .split('/')
    .filter(Boolean)
    .join('/');
}

/** Find the package snapshot file whose normalized path matches the exec/load target. */
function findArtifactFile(pkg, target) {
  if (!pkg || !Array.isArray(pkg.files) || !pkg.files.length || !target) return null;
  const key = normPath(target);
  if (!key) return null;
  return pkg.files.find((f) => normPath(f.path) === key) || null;
}

/** Observable bytes of the loaded module at the exec/load target (sha256 field or recomputed). */
function loadHashOf(execFact, pkg) {
  const target = execFact && execFact.resolvedTarget !== undefined ? execFact.resolvedTarget : (execFact ? execFact.target : null);
  const file = findArtifactFile(pkg, target);
  if (!file) return null;
  return file.sha256 || shaStr(file.content || '');
}

module.exports = { shaStr, normPath, findArtifactFile, loadHashOf };